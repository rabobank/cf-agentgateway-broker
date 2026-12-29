package plugin

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"filippo.io/age"
)

type originalPolicy struct {
	installation string
	recipient    age.Recipient
	days         int
	scopes       map[[2]string]mcpconfig.OriginalScope
}

func (s *Server) ConfigureOriginals(installation string, cfg *mcpconfig.OriginalsPolicy) error {
	if cfg == nil {
		return nil
	}
	recipient, err := age.ParseX25519Recipient(cfg.Recipient)
	if err != nil || installation == "" || cfg.RetentionDays < 1 || cfg.RetentionDays > 3650 || len(cfg.Scopes) == 0 {
		return errors.New("capsules.originals requires an age X25519 public recipient, 1–3650 retention days and explicit scopes")
	}
	p := &originalPolicy{installation: installation, recipient: recipient, days: cfg.RetentionDays, scopes: map[[2]string]mcpconfig.OriginalScope{}}
	for _, scope := range cfg.Scopes {
		key := [2]string{scope.Instance, scope.Tool}
		if _, exists := p.scopes[key]; exists || !mcpconfig.ValidID(scope.Instance) || !toolID.MatchString(scope.Tool) || (!scope.Arguments && !scope.Results) {
			return errors.New("invalid or duplicate capsules.originals scope")
		}
		p.scopes[key] = scope
	}
	s.originals = p
	return nil
}

func (p *originalPolicy) scope(identity Identity, tool string) mcpconfig.OriginalScope {
	if p == nil || identity.Installation != p.installation {
		return mcpconfig.OriginalScope{}
	}
	return p.scopes[[2]string{identity.Instance, tool}]
}

// Never include the transport envelope, headers or MCP _meta. Treat payload
// content as sensitive even inside tools explicitly approved by the operator.
func (p *originalPolicy) captureMCP(c *Capsule, body json.RawMessage) error {
	scope := p.scope(c.Identity, c.Tool)
	if c.Phase == "planned" && scope.Arguments {
		var request struct {
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			return err
		}
		return p.encrypt(c, "mcp_arguments", request)
	}
	if (c.Phase == "confirmed" || c.Phase == "failed") && scope.Results {
		var result struct {
			Content    json.RawMessage `json:"content,omitempty"`
			Structured json.RawMessage `json:"structuredContent,omitempty"`
			IsError    bool            `json:"isError"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			return err
		}
		return p.encrypt(c, "mcp_result", result)
	}
	return nil
}

func (p *originalPolicy) encrypt(c *Capsule, kind string, payload any) error {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, p.recipient)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(w).Encode(struct {
		ActionID string `json:"action_id"`
		Phase    string `json:"phase"`
		Tool     string `json:"tool,omitempty"`
		Payload  any    `json:"payload"`
	}{c.ID, c.Phase, c.Tool, payload}); err != nil {
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	c.EncryptedOriginal = buf.Bytes()
	c.Retention = &OriginalRetention{Kind: kind, ExpiresAt: c.ObservedAt.UTC().Truncate(time.Microsecond).AddDate(0, 0, p.days), CiphertextDigest: OriginalDigest(c.EncryptedOriginal)}
	return nil
}

func OriginalDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
