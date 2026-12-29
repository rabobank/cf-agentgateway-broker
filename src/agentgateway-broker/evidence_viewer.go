package main

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"

	"github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/action-state-group/capsule-viewer/go/emitter"
)

const evidenceRuntimeSHA256 = "c2ae5517a719cecee50d962defd4d667b6162e50ede1bcbf5ea6b43c7a42d57b"

// The upstream generic page refuses bundles without interval or membership
// evidence. Show the narrower browser verdict for our unproven export without
// changing the bundle, verifier, or behavior for an actual verification failure.
const unprovenEvidenceBootstrap = `(async () => {
  const app = document.getElementById("app");
  const bundle = window.__BUNDLE__;
  let context;
  try {
    context = await EvidenceGraph.buildVerifiedBundleContext(bundle);
  } catch {
    return renderEvidenceGraph(bundle, app);
  }
  const strict = context.strict;
  const passed = name => strict?.claims.some(check => check.name === name && check.status === "pass");
  if (strict?.verdict !== "INCOMPLETE" || !passed("records") || !passed("signatures") ||
      strict.claims.some(check => check.status === "fail") || strict.witnesses?.status === "fail" ||
      !strict.claims.some(check => check.name === "checkpoint" && check.findings.includes("checkpoint_signature_absent"))) {
    return renderEvidenceGraph(context, app);
  }
  const add = (parent, tag, text) => {
    const node = document.createElement(tag);
    node.textContent = text;
    parent.append(node);
    return node;
  };
  add(app, "h1", "Agentgateway evidence");
  add(app, "p", "Record signatures verified. Checkpoint inclusion and log completeness were not verified: this download contains no checkpoint proof.");
  add(app, "p", "To establish who signed these records, compare the public key with a trusted copy from the gateway operator.");
  if (!passed("graph_closure")) add(app, "p", "Some linked capsules were not included.");
  for (const record of context.records) {
    const entry = add(app, "article", "");
    const gateway = record.gateway;
    const phase = gateway?.phase ?? "capsule";
    const labels = {observed: "Model proposed a tool call", planned: "Agent requested a tool", confirmed: "Tool reported success", failed: "Tool reported an error"};
    add(entry, "h2", labels[phase] ?? phase);
    add(entry, "p", record.timestamp);
    const inference = gateway?.inference_tools_v1;
    if (inference) {
      add(entry, "p", "Model: " + (inference.response_model || "Not reported"));
      for (const call of inference.calls ?? []) add(entry, "p", "Proposed tool: " + call.name);
      add(entry, "p", "A proposal alone does not establish that the tool ran.");
    }
    if (gateway?.tool) add(entry, "p", "Tool: " + gateway.tool);
    if (gateway?.backends?.length) add(entry, "p", "Target: " + gateway.backends.join(", "));
    const proposal = gateway?.tool_proposal_v1;
    if (proposal) add(entry, "p", "Comparison with proposed tool and arguments: " + proposal.match);
    const proof = add(entry, "details", "");
    add(proof, "summary", "Signed metadata and verification details");
    add(proof, "p", "Capsule ID: " + record.capsule_id);
    add(proof, "p", "Producer public key: " + record.key_id);
    if (record.chain?.parent_capsule_id) add(proof, "p", "Attempt: " + record.chain.parent_capsule_id);
    add(proof, "pre", JSON.stringify(gateway ?? record, null, 2));
  }
})();`

var evidenceRecordID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func validDisclosure(artifact mcpconfig.EvidenceArtifact, preview mcpconfig.Disclosure) bool {
	var capsule map[string]any
	if json.Unmarshal(artifact.Capsule, &capsule) != nil {
		return false
	}
	var allowed any
	data, err := json.Marshal(preview)
	if err != nil || json.Unmarshal(data, &allowed) != nil || !reflect.DeepEqual(capsule["gateway_disclosure_v1"], allowed) {
		return false
	}
	for field := range capsule {
		switch field {
		case "action_id", "action_type", "assurance", "canonicalization_id", "capsule_id", "developer", "format_version", "gateway_disclosure_v1", "model_attestation", "operator", "provenance", "spec_version", "timestamp":
		default:
			return false
		}
	}
	capsule["signature"] = hex.EncodeToString(artifact.Envelope)
	capsule["key_id"] = artifact.KeyID
	verdict, _ := envelope.VerifyRecordSignature(capsule)
	return verdict == envelope.Authored
}

func loadEvidenceRuntime() ([]byte, error) {
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	runtime, err := os.ReadFile(filepath.Join(filepath.Dir(bin), "evidence-viewer", "evidence-graph.iife.js"))
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(runtime)) != evidenceRuntimeSHA256 {
		return nil, fmt.Errorf("evidence viewer runtime does not match the pinned release")
	}
	return runtime, nil
}

func renderInteractiveEvidence(report mcpconfig.EvidenceReport, root string, runtime []byte) (string, error) {
	if len(report.Records) == 0 || len(report.Records) > 3 {
		return "", fmt.Errorf("invalid evidence report size")
	}
	records := make([]map[string]any, 0, len(report.Records))
	for _, artifact := range report.Records {
		var record map[string]any
		d := json.NewDecoder(bytes.NewReader(artifact.Capsule))
		d.UseNumber()
		if err := d.Decode(&record); err != nil || record == nil || len(artifact.Envelope) == 0 || !evidenceRecordID.MatchString(artifact.KeyID) {
			return "", fmt.Errorf("invalid signed capsule in report")
		}
		record["signature"] = hex.EncodeToString(artifact.Envelope)
		record["key_id"] = artifact.KeyID
		if verdict, _ := envelope.VerifyRecordSignature(record); verdict != envelope.Authored {
			return "", fmt.Errorf("capsule signature could not be verified for the interactive report")
		}
		records = append(records, record)
	}
	value, err := bundle.BuildUnprovenBundle(records, root, bundle.UnprovenOptions{})
	if err != nil {
		return "", err
	}
	return emitter.EmitEvidenceGraphHTMLWithOptions(value, runtime, emitter.Options{Title: "Agentgateway evidence (no checkpoint proof)", CoreRuntimeSHA256: evidenceRuntimeSHA256, Bootstrap: unprovenEvidenceBootstrap, ThemeCSS: `#app { max-width: 55rem; margin: 2rem auto; padding: 1rem; font: 1rem/1.5 system-ui,sans-serif; overflow-wrap:anywhere } #app article { padding: 1.25rem; border: 1px solid #94a3b8; border-radius: .75rem; margin: 1rem 0 } #app summary { cursor:pointer } #app pre { white-space:pre-wrap }`})
}
