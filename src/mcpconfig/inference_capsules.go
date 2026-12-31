package mcpconfig

const ToolProposalHeader = "x-agw-tool-proposal"
const EvidenceAPIPath = "/internal/evidence"

// ConfigureInferenceCapsulePolicies installs response sanitation independently of
// extProc. The gateway applies transformations first, so a header added by the
// processor after persistence is preserved even though upstream values are removed.
func ConfigureInferenceCapsulePolicies(policies map[string]any) {
	policies["transformations"] = map[string]any{"response": map[string]any{
		"remove": []string{ToolProposalHeader},
	}}
	policies["extProc"] = InferenceCapsulePolicy()
}

// InferenceCapsulePolicy attaches the bounded, non-streaming prototype to chat
// completions. Only metadata from the gateway's verified key identifies the caller.
func InferenceCapsulePolicy() map[string]any {
	metadata := map[string]string{}
	for _, field := range []string{"installation", "instance", "org", "space"} {
		key := `"cf.agentgateway-broker/` + field + `"`
		metadata[field] = `coalesce(apiKey[` + key + `], "")`
	}
	return map[string]any{"conditional": []any{map[string]any{
		"condition": `request.method == "POST" && request.path == "/v1/chat/completions"`,
		"host":      "127.0.0.1:50051", "failureMode": "failOpen",
		"metadataContext": map[string]any{"cf-inference-capsules": metadata},
		"processingOptions": map[string]any{
			"requestHeaderMode": "send", "responseHeaderMode": "send",
			"requestBodyMode": "none", "responseBodyMode": "none",
			"requestTrailerMode": "skip", "responseTrailerMode": "skip",
			"allowModeOverride": true,
		},
	}}}
}
