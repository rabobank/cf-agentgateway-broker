package plugin

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	api "github.com/agentgateway/agentgateway/api"
)

type captureRepo struct {
	Repository
	latest Capsule
}

func (r *captureRepo) Authenticate(context.Context, string) (Identity, error) {
	return Identity{Installation: "lab", Instance: "one"}, nil
}
func (r *captureRepo) Save(_ context.Context, c Capsule) error { r.latest = c; return nil }

func TestScopedToolArguments(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	producer, err := NewProducer(key)
	if err != nil {
		t.Fatal(err)
	}
	repo := &captureRepo{}
	server := NewServer(repo, producer)
	identity, _ := repo.Authenticate(t.Context(), "")
	processor := NewInferenceProcessor(server, "lab")
	response := []byte(`{"choices":[{"message":{"content":"discard prose","tool_calls":[{"id":"one","type":"function","function":{"name":"echo","arguments":"{\"text\":\"keep this\"}"}},{"id":"two","type":"function","function":{"name":"other","arguments":"{\"text\":\"discard this\"}"}}]}}]}`)
	if processor.observe(t.Context(), identity, response) == "" || repo.latest.Retention != nil {
		t.Fatal("capture must default off")
	}
	recipient, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	policy := &mcpconfig.OriginalsPolicy{RetentionDays: 3, Recipient: recipient.Recipient().String(), Scopes: []mcpconfig.OriginalScope{{Instance: "one", Tool: "echo", Arguments: true}}}
	if err := server.ConfigureOriginals("lab", policy); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		c := repo.latest
		if c.Retention == nil || c.Retention.CiphertextDigest != OriginalDigest(c.EncryptedOriginal) {
			t.Fatal("missing encryption commitment")
		}
		r, err := age.Decrypt(bytes.NewReader(c.EncryptedOriginal), recipient)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(payload, []byte("keep this")) || bytes.Contains(payload, []byte("discard")) {
			t.Fatal("unexpected retained fields")
		}
		metadata, err := json.Marshal(c)
		if err != nil || strings.Contains(string(metadata), "keep this") || bytes.Contains(c.Bytes, []byte("keep this")) {
			t.Fatal("raw content in metadata")
		}
	}
	if processor.observe(t.Context(), identity, response) == "" {
		t.Fatal("observation failed")
	}
	check()
	_, err = server.CheckRequest(t.Context(), &api.McpRequest{Method: "tools/call", Headers: []*api.McpHeader{{Key: "authorization", Value: []byte("Bearer discard")}}, ServiceNames: []string{"target"}, McpRequest: []byte(`{"name":"echo","arguments":{"text":"keep this"},"_meta":{"extra":"discard"}}`)})
	if err != nil {
		t.Fatal(err)
	}
	check()
	policy.Recipient = recipient.String()
	if server.ConfigureOriginals("lab", policy) == nil {
		t.Fatal("accepted a private key instead of a public recipient")
	}
}
