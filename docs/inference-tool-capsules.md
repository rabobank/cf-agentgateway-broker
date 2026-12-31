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
3. The MCP planned capsule cites the observation in AAC `references[]`, with the
   call ID and match in the signed `gateway.tool_proposal_v1` extension. The
   outcome still references the planned capsule through its
   existing signed `chain`. The PostgreSQL and gateway integration specs verify
   these records, including their signatures with the producer public key:

   ```sh
   cd src/capsule-extmcp
   GOTOOLCHAIN=go1.27.0 go run github.com/onsi/ginkgo/v2/ginkgo --focus='Inference tool proposal capsules|recovers an inference proposal' ./integration ./postgres
   ```

## What is attested

The proposal capsule signs the authenticated service-instance identity, the
response model label when available, and the tool call IDs, names and argument
digests under `gateway.inference_tools_v1`. New records include `calls_total`,
the number of entries observed in `tool_calls` before individual calls were
filtered; `calls` may list fewer entries. Earlier POC records omit the total.

`gateway.phase` is `observed` for a proposal and `planned`, `confirmed`, or
`failed` for MCP evidence. `observed` is gateway-specific and never appears as
`effect.status`. The proposal has no effect claim and is separate from AAC's
`inference_completion` effect for request/response evidence. The POC leaves AAC
`domain` unset pending guidance on how to classify a proposal; generic AAC
readers may default it to `action`. Use `gateway.inference_tools_v1` to identify
the observation without implying that any tool ran.

The MCP hook
verifies that the supplied reference identifies a stored proposal for the same
installation and instance, and compares the resolved tool name and arguments.
`exact` means both matched. A different tool name returns `different` without
comparing arguments; differing argument digests also return `different`.
`unavailable` means the tool name matched but the arguments could not be
compared. Absent, invalid, cross-instance, or unresolvable references produce no
link; repository faults are logged without the supplied reference. A link is
an audit statement; it is neither authorization nor
proof that the proposal caused an action. The planned record can exist without
an outcome, for example after a later policy rejection or upstream failure.

Argument commitments hash strict JSON objects with deterministic member order,
preserving numeric tokens (`1` and `1.0` can differ after re-encoding). Missing
MCP arguments compare as `{}`. The sidecar inspects the bounded completion body,
but the ledger does not retain prompts, completions, raw arguments, or credentials.

Capture is off by default and best effort. SSE is not inspected, even when it
contains tool calls. The gateway decompresses supported upstream encodings for
eligible non-streaming completions before the processor sees the body. The
processor skips bodies that are still encoded, incomplete, over 1 MiB, or invalid
JSON, and responses with duplicate call IDs, more than 32
calls, and responses with no eligible function calls. Skip logs distinguish
known tool-bearing responses from cases where tool presence is unknown;
ordinary completions without tool calls are not logged as misses. Absence of a
proposal record is not evidence that the model proposed nothing.

The inline `extProc` hook waits for sealing and the ledger save before releasing
a captured response. The sidecar starts a 750 ms context deadline before
sealing for the persistence attempt; this is not an end-to-end response bound.
If the save reports an error, the sidecar omits the header, even though the
database might already have committed. The pinned gateway can fall open when
sending request headers to the processor fails. An independent gateway response
transformation strips upstream `X-Agw-Tool-Proposal` values before the processor
can add its own, including when capture falls open. The gateway has no response-side
fail-open, so a processor failure after the request phase can fail the chat
response. The header and signed record attest gateway observation. Local and
provider-hosted tools are outside the MCP hook.
