package plugin

import (
	mcpconfig "cf-mcp-config"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log"
	"mime"
	"regexp"
	"strings"
	"time"

	"github.com/action-state-group/capsule-emit/go/artifact"
	api "github.com/agentgateway/agentgateway/api"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	mode "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

const (
	inferencePhase  = "observed"
	maxCaptureBytes = 1 << 20
)

var (
	toolID    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	modelID   = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
	capsuleID = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type InferenceProcessor struct {
	extproc.UnimplementedExternalProcessorServer
	ledger       *Server
	installation string
}

func NewInferenceProcessor(ledger *Server, installation string) *InferenceProcessor {
	return &InferenceProcessor{ledger: ledger, installation: installation}
}

func (p *InferenceProcessor) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	var identity Identity
	var capture bool
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		response := &extproc.ProcessingResponse{}
		switch msg := req.Request.(type) {
		case *extproc.ProcessingRequest_RequestHeaders:
			fields := req.GetMetadataContext().GetFilterMetadata()["cf-inference-capsules"].GetFields()
			identity = Identity{Installation: fields["installation"].GetStringValue(), Instance: fields["instance"].GetStringValue(), Org: fields["org"].GetStringValue(), Space: fields["space"].GetStringValue()}
			response.Response = &extproc.ProcessingResponse_RequestHeaders{RequestHeaders: &extproc.HeadersResponse{}}
		case *extproc.ProcessingRequest_ResponseHeaders:
			headers := msg.ResponseHeaders.GetHeaders()
			mediaType, _, _ := mime.ParseMediaType(headerValue(headers, "content-type"))
			encoding := headerValue(headers, "content-encoding")
			capture = identity.Installation != "" && identity.Installation == p.installation && identity.Instance != "" &&
				!msg.ResponseHeaders.EndOfStream && headerValue(headers, ":status") == "200" &&
				mediaType == "application/json" && (encoding == "" || encoding == "identity")
			response.Response = &extproc.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extproc.HeadersResponse{
				Response: &extproc.CommonResponse{HeaderMutation: &extproc.HeaderMutation{RemoveHeaders: []string{mcpconfig.ToolProposalHeader}}},
			}}
			if capture {
				response.ModeOverride = &mode.ProcessingMode{ResponseBodyMode: mode.ProcessingMode_BUFFERED_PARTIAL}
			} else if mediaType == "text/event-stream" {
				logCaptureSkip("event_stream", "unknown")
			} else {
				logCaptureSkip("ineligible_response", "unknown")
			}
		case *extproc.ProcessingRequest_ResponseBody:
			body := msg.ResponseBody
			common := &extproc.CommonResponse{}
			if capture {
				switch {
				case !body.EndOfStream || len(body.Body) > maxCaptureBytes:
					logCaptureSkip("incomplete_or_oversized_body", "unknown")
				case len(body.Body) > 0:
					if id := p.observe(stream.Context(), identity, body.Body); id != "" {
						common.HeaderMutation = &extproc.HeaderMutation{SetHeaders: []*core.HeaderValueOption{{
							Header:       &core.HeaderValue{Key: mcpconfig.ToolProposalHeader, RawValue: []byte(id)},
							AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
						}}}
					}
				default:
					logCaptureSkip("empty_body", "unknown")
				}
			}
			capture = false
			response.Response = &extproc.ProcessingResponse_ResponseBody{ResponseBody: &extproc.BodyResponse{Response: common}}
		default:
			return errors.New("unexpected inference extProc message")
		}
		if err := stream.Send(response); err != nil {
			return err
		}
	}
}

func headerValue(headers *core.HeaderMap, name string) string {
	for _, header := range headers.GetHeaders() {
		if strings.EqualFold(header.Key, name) {
			if len(header.RawValue) != 0 {
				return string(header.RawValue)
			}
			return header.Value
		}
	}
	return ""
}

func (p *InferenceProcessor) observe(ctx context.Context, identity Identity, body []byte) string {
	var response struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				ToolCalls []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if jsonv2.Unmarshal(body, &response) != nil {
		logCaptureSkip("invalid_completion", "unknown")
		return ""
	}
	var tools InferenceTools
	var originals []struct{ ID, Name, Arguments string }
	if modelID.MatchString(response.Model) {
		tools.Model = response.Model
	}
	seen := map[string]bool{}
	for _, choice := range response.Choices {
		for _, call := range choice.Message.ToolCalls {
			tools.CallsTotal++
			if tools.CallsTotal > 32 {
				logCaptureSkip("too_many_calls", "present")
				return ""
			}
			if call.ID != "" && seen[call.ID] {
				logCaptureSkip("duplicate_call_id", "present")
				return ""
			}
			seen[call.ID] = true
			if call.Type != "function" || !toolID.MatchString(call.ID) || !toolID.MatchString(call.Function.Name) || call.Function.Arguments == "" {
				continue
			}
			digest := argumentsDigest([]byte(call.Function.Arguments))
			if digest != "" {
				tools.Calls = append(tools.Calls, ToolProposal{ID: call.ID, Name: call.Function.Name, ArgumentsDigest: digest})
				if p.ledger.originals.scope(identity, call.Function.Name).Arguments {
					originals = append(originals, struct{ ID, Name, Arguments string }{call.ID, call.Function.Name, call.Function.Arguments})
				}
			}
		}
	}
	if len(tools.Calls) == 0 {
		if tools.CallsTotal > 0 {
			logCaptureSkip("no_eligible_calls", "present")
		}
		return ""
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	record := Capsule{ID: hex.EncodeToString(nonce[:]), Phase: inferencePhase, Identity: identity, ObservedAt: time.Now().UTC(), Inference: &tools}
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	if len(originals) > 0 {
		if err := p.ledger.originals.encrypt(&record, "proposed_arguments", originals); err != nil {
			logCaptureSkip("encryption_error", "present")
			return ""
		}
	}
	if p.ledger.persist(ctx, &record, nil) != nil {
		logCaptureSkip("persistence_error", "present")
		return ""
	}
	return record.ID
}

// Fixed labels keep operator diagnostics free of response content and identifiers.
func logCaptureSkip(reason, toolCalls string) {
	log.Printf("inference tool capsule skipped reason=%s tool_calls=%s", reason, toolCalls)
}

func (s *Server) proposalLink(ctx context.Context, req *api.McpRequest, caller Identity, tool string, args json.RawMessage) *ProposalLink {
	var reference string
	for _, header := range req.Headers {
		if strings.EqualFold(header.Key, mcpconfig.ToolProposalHeader) {
			if reference != "" || len(header.Value) == 0 {
				return nil
			}
			reference = string(header.Value)
		}
	}
	id, callID, ok := strings.Cut(reference, ":")
	if !ok || !capsuleID.MatchString(id) || !toolID.MatchString(callID) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	proposal, err := s.repo.Get(ctx, id)
	if err != nil {
		switch {
		case errors.Is(err, artifact.ErrNotFound):
		case errors.Is(err, context.DeadlineExceeded):
			log.Print("inference proposal lookup failed reason=deadline")
		case errors.Is(err, context.Canceled):
			log.Print("inference proposal lookup failed reason=canceled")
		default:
			log.Print("inference proposal lookup failed reason=repository_error")
		}
		return nil
	}
	if proposal.Phase != inferencePhase || proposal.Inference == nil ||
		proposal.Identity.Installation != caller.Installation || proposal.Identity.Instance != caller.Instance {
		return nil
	}
	for _, call := range proposal.Inference.Calls {
		if call.ID == callID {
			match := "different"
			if call.Name == tool {
				digest := argumentsDigest(args)
				switch {
				case digest == "":
					match = "unavailable"
				case digest == call.ArgumentsDigest:
					match = "exact"
				}
			}
			return &ProposalLink{CapsuleID: id, CallID: callID, Match: match}
		}
	}
	return nil
}

// This POC preserves numeric tokens to avoid collapsing distinct large numbers
// or confusing a JSON number with a string. Re-encoding numbers can change the digest.
func argumentsDigest(args []byte) string {
	if len(args) == 0 {
		args = []byte("{}")
	}
	v := jsontext.Value(args).Clone()
	if v.Kind() != '{' || v.Canonicalize(jsontext.CanonicalizeRawInts(false), jsontext.CanonicalizeRawFloats(false)) != nil {
		return ""
	}
	digest := sha256.Sum256(v)
	return hex.EncodeToString(digest[:])
}
