package main

import (
	"bytes"
	mcpconfig "cf-mcp-config"
	"strings"
	"testing"
)

func TestEvidenceProposalCount(t *testing.T) {
	for _, tt := range []struct {
		name          string
		total         int
		want, notWant string
	}{
		{"filtered", 2, "suggested 2 tool calls", "suggested 1 tool call"},
		{"legacy", 0, "1 tool call listed", "suggested 1 tool call"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			page := evidencePage{Snapshot: true, Items: []mcpconfig.EvidenceItem{{Phase: "observed", CallsTotal: tt.total}}}
			item := &page.Items[0]
			item.Calls = append(item.Calls, mcpconfig.EvidenceCall{Name: "echo"})
			var out bytes.Buffer
			if err := evidenceReport.ExecuteTemplate(&out, "evidence-records", page); err != nil {
				t.Fatal(err)
			}
			if html := out.String(); !strings.Contains(html, tt.want) || strings.Contains(html, tt.notWant) || (tt.total == 2 && !strings.Contains(html, "1 of 2 tool calls listed")) {
				t.Fatalf("unexpected rendered proposal count: %s", html)
			}
		})
	}
}
