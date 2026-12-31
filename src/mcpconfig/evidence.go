package mcpconfig

import (
	"encoding/json"
	"time"
)

type EvidenceReport struct {
	Records []EvidenceArtifact `json:"records"`
}

type EncryptedCapture struct {
	ID         string `json:"capsule_id"`
	ActionID   string `json:"action_id"`
	Kind       string `json:"kind"`
	Digest     string `json:"ciphertext_sha256"`
	Ciphertext []byte `json:"ciphertext"`
}

type EvidenceArtifact struct {
	Capsule  json.RawMessage `json:"capsule"`
	Envelope []byte          `json:"envelope"`
	KeyID    string          `json:"key_id"`
}

// EvidencePage is the gateway management API response. Verification is against
// the configured producer key; no checkpoint inclusion is implied.
type EvidencePage struct {
	Items []EvidenceItem `json:"items"`
	Next  string         `json:"next,omitempty"`
}

type EvidenceItem struct {
	OriginalKind   string         `json:"original_kind,omitempty"`
	OriginalExpiry *time.Time     `json:"original_expiry,omitempty"`
	ID             string         `json:"id"`
	ObservedAt     time.Time      `json:"observed_at"`
	Phase          string         `json:"phase"`
	Tool           string         `json:"tool,omitempty"`
	Parent         string         `json:"parent,omitempty"`
	Model          string         `json:"model,omitempty"`
	CallsTotal     int            `json:"calls_total,omitempty"`
	Calls          []EvidenceCall `json:"calls,omitempty"`
	Proposal       string         `json:"proposal,omitempty"`
	CallID         string         `json:"call_id,omitempty"`
	Match          string         `json:"match,omitempty"`
	Backends       []string       `json:"backends,omitempty"`
	Binding        string         `json:"binding,omitempty"`
	AuthMethod     string         `json:"auth_method,omitempty"`
	InputDigest    string         `json:"input_digest,omitempty"`
	OutputDigest   string         `json:"output_digest,omitempty"`
}

type EvidenceCall struct {
	ID, Name, ArgumentsDigest string
}

// Disclosure is intentionally separate from EvidenceItem: future internal
// fields must never flow into investigator downloads by default.
type Disclosure struct {
	Phase      string   `json:"phase"`
	ObservedAt string   `json:"event_time,omitempty"`
	Tools      []string `json:"tools,omitempty"`
	Model      string   `json:"model,omitempty"`
	Backends   []string `json:"backends,omitempty"`
	Match      string   `json:"proposal_match,omitempty"`
	Source     string   `json:"source_capsule_id,omitempty"`
}

func (item EvidenceItem) Disclose(fields []string) Disclosure {
	out := Disclosure{Phase: item.Phase}
	for _, field := range fields {
		switch field {
		case "time":
			out.ObservedAt = item.ObservedAt.UTC().Format(time.RFC3339Nano)
		case "tools":
			if out.Tools != nil {
				continue
			}
			if item.Tool != "" {
				out.Tools = []string{item.Tool}
			}
			for _, call := range item.Calls {
				out.Tools = append(out.Tools, call.Name)
			}
		case "model":
			out.Model = item.Model
		case "backends":
			out.Backends = item.Backends
		case "match":
			out.Match = item.Match
		case "source":
			out.Source = item.ID
		}
	}
	return out
}
