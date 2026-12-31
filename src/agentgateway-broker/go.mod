module agentgateway-broker

go 1.27.0

require (
	cf-mcp-config v0.0.0
	github.com/action-state-group/agent-action-capsule/go v0.28.0
	github.com/action-state-group/capsule-emit/go v0.5.0
	github.com/action-state-group/capsule-viewer/go v0.44.0
)

require (
	github.com/action-state-group/checkpointed-local-log/go v0.6.0 // indirect
	github.com/btcsuite/btcd/btcec/v2 v2.5.1 // indirect
	github.com/btcsuite/btcd/chainhash/v2 v2.0.0 // indirect
	github.com/datatrails/go-datatrails-merklelog/mmr v0.4.2-0.20250428132117-275103a34a08 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/fxamacker/cbor/v2 v2.9.0 // indirect
	github.com/veraison/go-cose v1.3.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/net v0.65.0 // indirect
)

replace cf-mcp-config => ../mcpconfig
