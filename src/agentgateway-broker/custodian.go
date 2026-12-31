package main

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
)

//go:embed usageui/custodian.js
var custodianBootstrap string

var custodianTemplate = template.Must(template.ParseFS(usageAssets, "usageui/custodian.html"))

func renderCustodian(capture mcpconfig.EncryptedCapture) ([]byte, error) {
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return custodianHTML(capture, filepath.Join(filepath.Dir(bin), "custodian"))
}

func custodianHTML(capture mcpconfig.EncryptedCapture, dir string) ([]byte, error) {
	if capture.ActionID == "" || len(capture.Ciphertext) == 0 || fmt.Sprintf("%x", sha256.Sum256(capture.Ciphertext)) != capture.Digest {
		return nil, fmt.Errorf("invalid encrypted capture")
	}
	wasm, err := os.ReadFile(filepath.Join(dir, "age.wasm"))
	if err != nil {
		return nil, err
	}
	shim, err := os.ReadFile(filepath.Join(dir, "wasm_exec.js"))
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(capture)
	if err != nil {
		return nil, err
	}
	// Only build-time code is executable. All record data is escaped JSON,
	// and the WebAssembly bytes are base64 in a separate inert element.
	script := string(shim) + "\n" + custodianBootstrap
	hash := sha256.Sum256([]byte(script))
	var buf bytes.Buffer
	err = custodianTemplate.Execute(&buf, struct {
		ID, Kind, Hash, WASM string
		Script, Data         template.JS
	}{
		capture.ID, capture.Kind, base64.StdEncoding.EncodeToString(hash[:]), base64.StdEncoding.EncodeToString(wasm), template.JS(script), template.JS(data),
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
