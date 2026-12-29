package plugin

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/ed25519"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	emit "github.com/action-state-group/capsule-emit/go"
	"time"
)

type SignedProducer struct{ identity emit.SigningIdentity }

// SealDisclosure signs only a scoped projection constructed by the gateway.
// Do not reuse the source capsule ID, time, effect, or identity as the issuer.
func (p *SignedProducer) SealDisclosure(id string, fields mcpconfig.Disclosure) (emit.Result, error) {
	data, err := json.Marshal(fields)
	if err != nil {
		return emit.Result{}, err
	}
	return emit.Seal(emit.SealInput{Identity: p.identity, Runtime: "agentgateway", Capsule: emit.Input{
		ActionID: id, ActionType: emit.ActionTypeFYI, Operator: "gateway", Developer: "cf-agentgateway-disclosure@v1", Timestamp: time.Now().UTC(), Provenance: emit.ProvenanceCollector,
		Extensions: []emit.Extension{{Name: "gateway_disclosure_v1", Value: data}},
	}})
}

func NewProducer(key ed25519.PrivateKey) (*SignedProducer, error) {
	identity, err := emit.NewEd25519SigningIdentity(key)
	if err != nil {
		return nil, err
	}
	return &SignedProducer{identity: identity}, nil
}

func (p *SignedProducer) Seal(record Capsule, body json.RawMessage) (emit.Result, error) {
	metadata, err := gatewayMetadata(record)
	if err != nil {
		return emit.Result{}, err
	}
	input := emit.Input{ActionID: record.ID, ActionType: emit.ActionTypeFYI, Operator: record.Identity.Installation, Developer: "cf-agentgateway-capsule@v1", Timestamp: record.ObservedAt, Provenance: emit.ProvenanceCollector, Extensions: []emit.Extension{{Name: "gateway", Value: metadata}}}
	if record.Retention != nil {
		retention, err := json.Marshal(record.Retention)
		if err != nil {
			return emit.Result{}, err
		}
		input.Extensions = append(input.Extensions, emit.Extension{Name: "gateway_original_v1", Value: retention})
	}
	sealed := emit.SealInput{Capsule: input, Identity: p.identity, Runtime: "agentgateway"}
	if record.Inference != nil {
		// A model proposal is an observation; it does not assert a tool effect.
		return emit.Seal(sealed)
	}
	// Validate before decoding can collapse duplicate names or replace invalid Unicode.
	if !jsontext.Value(body).IsValid() {
		return emit.Result{}, errors.New("MCP body must be valid JSON with unique object names and valid Unicode")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return emit.Result{}, err
	}
	canonical, err := emit.CanonicalizeForDigest(decoded)
	if err != nil {
		return emit.Result{}, err
	}
	// RawMessage also keeps a JSON null body distinct from an absent Seal payload.
	encodedBody, err := json.Marshal(canonical)
	if err != nil {
		return emit.Result{}, err
	}
	sealed.Capsule.Effect = &emit.Effect{Type: "mcp.tools.call", Status: emit.EffectStatus(record.Phase), IrreversibilityClass: emit.IrreversibilityTwoWay}
	if record.Phase != "planned" {
		sealed.Capsule.Effect.EffectAttestation = emit.AttestationRuntimeClaimed
	}
	digest, err := emit.DigestJSON(json.RawMessage(encodedBody))
	if err != nil {
		return emit.Result{}, err
	}
	if record.Parent != "" {
		sealed.Capsule.Effect.ResponseDigest = digest
	}
	if record.Parent == "" {
		sealed.Payload = json.RawMessage(encodedBody)
		if record.Proposal != nil {
			sealed.Capsule.References = []emit.Reference{{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: record.Proposal.CapsuleID}}
		}
	} else {
		sealed.AgentOutput = json.RawMessage(encodedBody)
		sealed.Capsule.Chain = &emit.Chain{ParentCapsuleID: record.Parent, Relation: emit.ChainConfirms}
	}
	return emit.Seal(sealed)
}

func gatewayMetadata(record Capsule) ([]byte, error) {
	if record.Inference != nil {
		return json.Marshal(struct {
			Installation string          `json:"installation"`
			Instance     string          `json:"service_instance_id"`
			Org          string          `json:"org_id,omitempty"`
			Space        string          `json:"space_id,omitempty"`
			Phase        string          `json:"phase"`
			BodyEncoding string          `json:"body_encoding"`
			Inference    *InferenceTools `json:"inference_tools_v1"`
		}{record.Identity.Installation, record.Identity.Instance, record.Identity.Org, record.Identity.Space, record.Phase, "tool-arguments/json-preserve-numbers/v1", record.Inference})
	}
	return json.Marshal(struct {
		Identity
		Phase        string        `json:"phase"`
		Tool         string        `json:"tool"`
		Backends     []string      `json:"backends"`
		BodyEncoding string        `json:"body_encoding"`
		Proposal     *ProposalLink `json:"tool_proposal_v1,omitempty"`
	}{record.Identity, record.Phase, record.Tool, record.Backends, "mcp-json/canonicalize-for-digest/v1", record.Proposal})
}
