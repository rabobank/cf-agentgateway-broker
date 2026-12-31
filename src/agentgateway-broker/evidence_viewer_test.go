package main

import (
	mcpconfig "cf-mcp-config"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-viewer/go/emitter"
)

func TestInteractiveEvidenceReport(t *testing.T) {
	runtime, err := os.ReadFile("../../cf/dist/broker/bin/evidence-viewer/evidence-graph.iife.js")
	if os.IsNotExist(err) {
		t.Skip("run scripts/evidence-viewer to install the pinned release asset")
	}
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := emit.NewEd25519SigningIdentity(private)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(action string, ref []emit.Reference) emit.Result {
		t.Helper()
		result, err := emit.Seal(emit.SealInput{Identity: identity, Runtime: "agentgateway", Capsule: emit.Input{
			ActionID: action, ActionType: emit.ActionTypeFYI, Operator: "fixture", Developer: "fixture", Timestamp: time.Now().UTC(), Provenance: emit.ProvenanceCollector, References: ref,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	proposal := seal("proposal", nil)
	attempt := seal("attempt", []emit.Reference{{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: proposal.CapsuleID}})
	report := mcpconfig.EvidenceReport{Records: []mcpconfig.EvidenceArtifact{
		{Capsule: attempt.Payload, Envelope: attempt.Envelope, KeyID: hex.EncodeToString(pub)},
		{Capsule: proposal.Payload, Envelope: proposal.Envelope, KeyID: hex.EncodeToString(pub)},
	}}
	page, err := renderInteractiveEvidence(report, attempt.CapsuleID, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page, "Content-Security-Policy") || strings.Contains(page, `<script src=`) {
		t.Fatal("expected a self-contained, CSP-protected report")
	}
	raw, err := emitter.ExtractBundle([]byte(page))
	if err != nil {
		t.Fatal(err)
	}
	value, err := bundle.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if value["root"] != attempt.CapsuleID || len(value["records"].([]any)) != 2 {
		t.Fatal("wrong report root or records")
	}
	if _, err := renderInteractiveEvidence(report, attempt.CapsuleID, []byte("wrong runtime")); err == nil {
		t.Fatal("accepted an unpinned viewer runtime")
	}
}
