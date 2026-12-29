package plugin

import (
	mcpconfig "cf-mcp-config"
	"context"
	"encoding/json"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
)

//go:generate go run github.com/maxbrunsfeld/counterfeiter/v6 -generate
//counterfeiter:generate . Repository
type Repository interface {
	Authenticate(context.Context, string) (Identity, error)
	Save(context.Context, Capsule) error
	Get(context.Context, string) (Capsule, error)
}

type Identity struct {
	Installation     string                                `json:"installation"`
	Instance         string                                `json:"service_instance_id"`
	Org              string                                `json:"org_id,omitempty"`
	Space            string                                `json:"space_id,omitempty"`
	Binding          string                                `json:"binding_id,omitempty"`
	Target           string                                `json:"target,omitempty"`
	Account          mcpconfig.Account                     `json:"service_account,omitempty"`
	SelectedIdentity mcpconfig.SelectedIdentity            `json:"selected_identity,omitempty"`
	TargetIdentities map[string]mcpconfig.SelectedIdentity `json:"target_identities,omitempty"`
}

type Capsule struct {
	ID                string
	Identity          Identity
	Phase             string
	Parent            string
	Tool              string
	Backends          []string
	ObservedAt        time.Time
	Bytes             []byte
	Envelope          []byte
	Inference         *InferenceTools    `json:",omitempty"`
	Proposal          *ProposalLink      `json:",omitempty"`
	Retention         *OriginalRetention `json:",omitempty"`
	EncryptedOriginal []byte             `json:"-"`
}

type OriginalRetention struct {
	Kind             string    `json:"kind"`
	ExpiresAt        time.Time `json:"expires_at"`
	CiphertextDigest string    `json:"ciphertext_sha256"`
}

type InferenceTools struct {
	Model      string         `json:"response_model,omitempty"`
	CallsTotal int            `json:"calls_total,omitempty"` // Absent on capsules written before totals were recorded.
	Calls      []ToolProposal `json:"calls"`
}

type ToolProposal struct {
	ID              string `json:"tool_call_id"`
	Name            string `json:"name"`
	ArgumentsDigest string `json:"arguments_digest"`
}

type ProposalLink struct {
	CapsuleID string `json:"inference_capsule_id"`
	CallID    string `json:"tool_call_id"`
	Match     string `json:"match"`
}

//counterfeiter:generate . Producer
type Producer interface {
	Seal(Capsule, json.RawMessage) (emit.Result, error)
}
