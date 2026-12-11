# Inference tool capsules (proof of concept)

Agentgateway records function calls proposed in non-streaming OpenAI-compatible
chat completions. The loopback capsule sidecar signs one observation per
response with eligible proposals. The same PostgreSQL ledger and checkpoint
workers used for [MCP evidence](mcp-capsules.md) store the new record type.

## Enable and try it

- For consolidated gateway configuration set `capsules.inference_tools: true`.
  This enables inference proposal capture. Managed MCP bindings authenticate
  independently and do not participate in the POC's dispatch correlation.
- For an end-to-end demo use the legacy development environment: set
  `CAPSULE_INFERENCE_TOOLS=true` on the gateway (launcher and sidecar) and configure
  one shared target in `MCP_SERVERS`. Use the same inference service-instance key
  for chat and `/mcp`. Configure a fixture model to propose a tool offered by that
  target, such as `echo`.

1. POST to `/v1/chat/completions` with `stream: false`, a function tool definition,
   and the inference service-instance key. Read `X-Agw-Tool-Proposal` from the
   response; it contains the signed capsule ID and is only set after the save.
2. Initialize an MCP session. Dispatch the chosen tool using `tools/call` through
   `/mcp` and send `X-Agw-Tool-Proposal: <capsule-id>:<model-tool-call-id>` on that
   request. The gateway forwards the reference to its guardrail, stripping it
   from the upstream MCP HTTP request.
3. The MCP planned capsule's signed `gateway.tool_proposal_v1` extension links to
   the observation. The outcome still references the planned capsule through its
   existing signed `chain`. The PostgreSQL and gateway integration specs verify
   these records, including their signatures with the producer public key:

   ```sh
   cd src/capsule-extmcp
   GOTOOLCHAIN=go1.27.0 go run github.com/onsi/ginkgo/v2/ginkgo --focus='Inference tool proposal capsules|recovers an inference proposal' ./integration ./postgres
   ```

## What is attested

The proposal capsule signs the authenticated service-instance identity, the
response model label when available, and the tool call IDs, names and argument
digests under `gateway.inference_tools_v1`. It has no effect claim. The MCP hook
verifies that the supplied reference identifies a stored proposal for the same
installation and instance, and compares the resolved tool name and arguments.
`exact` denotes a match, `different` denotes a difference, and `unavailable`
means the arguments could not be compared. Invalid or cross-instance references
produce no link. A link is an audit statement; it is neither authorization nor
proof that the proposal caused an action. The planned record can exist without
an outcome, for example after a later policy rejection or upstream failure.

Argument commitments hash strict JSON objects with deterministic member order,
preserving numeric tokens (`1` and `1.0` can differ after re-encoding). Missing
MCP arguments compare as `{}`. The sidecar inspects the bounded completion body,
but the ledger does not retain prompts, completions, raw arguments, or credentials.

Capture is off by default. The POC captures complete JSON bodies up to 1 MiB and
skips SSE, unsupported responses, and ledger write failures. `extProc` is still
inline: a processor failure during response processing can affect the request.
The header and signed record show gateway observation, not client receipt or a
provider attestation. Local and provider-hosted tools are outside the MCP hook.
