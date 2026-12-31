# Tool evidence retention — draft control design

This is a first control for an assessed use case, not a classification of the
AI system or a compliance claim. Determine the intended purpose, risk category,
provider/deployer role and applicable dates for each deployment. For example,
Annex III distinguishes creditworthiness assessment of natural persons from
financial fraud detection. Being deployed by a bank is not itself the test.

## Evidence and gaps

| Regulation (EU) 2024/1689 | What the gateway contributes | What the operator still needs |
| --- | --- | --- |
| [Art. 12](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12) | Signed timestamps, selected tool proposals, MCP requests and observed outcomes | Define relevant events for the intended purpose and monitor capture gaps. SSE and some error paths remain uncovered. The special logging list in 12(3) concerns Annex III 1(a). |
| [Art. 19](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19), [Art. 26(6)](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26) | Gateway log and separately expiring encrypted payloads | For covered high-risk systems retain automatically generated logs under the relevant party's control for an appropriate period, generally at least six months unless applicable law provides otherwise. Integrate financial-sector recordkeeping into existing governance. Payload expiry is not log retention. |
| [Art. 14](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-14), Art. 26, Art. 72 | Tool request and outcome evidence for investigation | Document responsible human oversight, intervention decisions, monitoring, escalation, incident response and applicable impact assessments outside this feature. |

## Opt-in lab configuration

Generate an age X25519 identity in a custodian-controlled environment. Keep
the private identity outside CF. Supply only the public recipient in the
gateway configuration, under the existing `capsules` block. Example for a
synthetic, non-sensitive fixture:

```yaml
capsules:
  inference_tools: true
  originals:
    age_recipient: "<age1... public recipient>"
    retention_days: 7
    scopes:
      - service_instance_id: "<approved-instance-guid>"
        tool: echo
        arguments: true
        results: false
```

Omit `originals` to disable collection. Each installation-local instance and
tool pair must be unique. `arguments` captures eligible function argument
strings from non-streaming model proposals and the MCP arguments object at
the request hook. `results` captures MCP content, structuredContent and
isError. The policy matches the name visible at each hook (MCP names can be
resolved before dispatch); use distinct scopes if instance IDs differ.
These are selected JSON values, not byte-for-byte transport transcripts.
Headers, top-level MCP `_meta`, prompt text and assistant prose are excluded.
Payloads may themselves contain personal data or secrets. Do not enable this
prototype on tools whose payloads could contain credentials or unapproved data.

The sidecar encrypts before persistence. `gateway_original_v1` signs the
capture kind, scheduled expiry and ciphertext SHA-256. PostgreSQL stores the
age file separately in `agw_capsule_originals`, atomically with the signed
artifact and CLL append. The broker, dashboard and investigator exports have
no plaintext access. Expiry runs on sidecar startup and hourly per log, even
after capture is disabled. Outages delay deletion; backups require their own
retention policy. Changing the recipient affects future captures only.

For an offline browser review, set `dashboard.llm.custodian_viewer: true` on
the broker alongside `dashboard.llm.evidence`. This allows users with the
existing instance visibility to download an encrypted copy of a single
unexpired capture. Choose **Download encrypted capture**, open the trusted
HTML locally and choose an age X25519 identity file or paste its private key
line. The Go WebAssembly viewer runs offline; the key is never a form field
sent to the broker. Use **Clear and lock** and close the tab when done.
Browser extensions and clipboard tools may still have access. Downloads do
not expire with the server copy. Keep them under custodian controls. The
viewer checks the digest and event ID, not independent signer trust.

For a controlled recovery test, a database custodian retrieves the ciphertext
for a permitted, unexpired log/record pair. Verify the original signed capsule
and compare its ciphertext digest before decrypting offline with the matching
age identity. Check the decrypted action ID against the signed action ID.
The dashboard displays the signed schedule, not a statement of availability.
This draft does not implement a custodian authorization service, approval or
access log, legal holds, or secure deletion from backups. Those controls and
the retention schedule require review before any production enablement.
