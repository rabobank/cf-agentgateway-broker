//go:build js && wasm

// The custodian runs only in the downloaded HTML document. A fresh WebAssembly
// instance handles one decryption and exits without retaining a key callback.
package main

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"syscall/js"

	"filippo.io/age"
)

func main() {
	doc := js.Global().Get("document")
	element := func(id string) js.Value { return doc.Call("getElementById", id) }
	status := element("status")
	var capture mcpconfig.EncryptedCapture
	if json.Unmarshal([]byte(element("capture").Get("textContent").String()), &capture) != nil {
		status.Set("textContent", "Invalid capture.")
		return
	}
	digest := sha256.Sum256(capture.Ciphertext)
	if hex.EncodeToString(digest[:]) != capture.Digest {
		status.Set("textContent", "The encrypted file does not match its digest.")
		return
	}
	key := element("identity")
	value := key.Get("value").String()
	key.Set("value", "")
	var identity *age.X25519Identity
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "AGE-SECRET-KEY-") {
			identity, _ = age.ParseX25519Identity(line)
			break
		}
	}
	if identity == nil {
		status.Set("textContent", "Choose an age X25519 identity file or paste its AGE-SECRET-KEY line.")
		return
	}
	reader, err := age.Decrypt(bytes.NewReader(capture.Ciphertext), identity)
	if err != nil {
		status.Set("textContent", "Cannot unlock this capture. Check the key and the file.")
		return
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		status.Set("textContent", "The encrypted payload failed authentication.")
		return
	}
	defer clear(data)
	var original struct {
		Action  string          `json:"action_id"`
		Payload json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(data, &original) != nil || original.Action != capture.ActionID || len(original.Payload) == 0 {
		status.Set("textContent", "The payload does not match this event.")
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, original.Payload, "", "  ") != nil {
		return
	}
	element("payload").Set("textContent", pretty.String())
	status.Set("textContent", "Unlocked locally. The original matches this event.")
}
