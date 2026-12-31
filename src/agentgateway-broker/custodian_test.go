package main

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"testing"
)

func TestCustodianDocument(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"age.wasm", "wasm_exec.js"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := mcpconfig.EncryptedCapture{ID: "record", ActionID: "</script><script>unexpected</script>", Ciphertext: []byte("fixture")}
	if _, err := custodianHTML(c, dir); err == nil {
		t.Fatal("accepted mismatched digest")
	}
	c.Digest = fmt.Sprintf("%x", sha256.Sum256(c.Ciphertext))
	page, err := custodianHTML(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("fixture\n" + custodianBootstrap))
	for _, want := range []string{"connect-src 'none'", "form-action 'none'", "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), `type="password"`} {
		if !bytes.Contains([]byte(html.UnescapeString(string(page))), []byte(want)) {
			t.Errorf("missing %s", want)
		}
	}
	if bytes.Contains(page, []byte("<form")) || bytes.Contains(page, []byte("<script>unexpected")) {
		t.Fatal("unexpected form or executable record content")
	}
}
