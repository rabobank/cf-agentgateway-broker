package main

import (
	mcpconfig "cf-mcp-config"
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

var evidenceTemplate = template.Must(template.ParseFS(usageAssets, "usageui/evidence.html", "usageui/nav.html", "usageui/evidence-records.html"))
var evidenceReport = template.Must(template.ParseFS(usageAssets, "usageui/evidence-report.html", "usageui/evidence-records.html"))

type evidenceOption struct{ ID, Name string }
type evidencePage struct {
	usagePage
	Instances                                []evidenceOption
	Selected, Next, Download                 string
	InstanceName                             string
	Items                                    []mcpconfig.EvidenceItem
	Interactive                              bool
	Custodian                                bool
	Snapshot                                 bool
	Phase, Tool                              string
	Proposals, Attempts, Successes, Failures int
	Review                                   *mcpconfig.EvidenceItem
	Preview                                  *mcpconfig.Disclosure
	Fields                                   []string
}

func (p evidencePage) Includes(field string) bool { return slices.Contains(p.Fields, field) }

func (b *Broker) evidenceDashboard(w http.ResponseWriter, r *http.Request) {
	page := evidencePage{usagePage: usagePage{UsageAI: b.usageUI.cfg.LLM.Usage, Evidence: true, OnEvidence: true}}
	status := http.StatusOK
	export := false
	var interactive string
	var custodian []byte
	var disclosure *mcpconfig.EvidenceArtifact
	defer func() {
		if disclosure != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", `attachment; filename="investigator-evidence.json"`)
			_ = json.NewEncoder(w).Encode(disclosure)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if custodian != nil {
			w.Header().Set("Content-Disposition", `attachment; filename="encrypted-capture.html"`)
			_, _ = w.Write(custodian)
			return
		}
		if interactive != "" {
			// The upstream emitter adds a hash-pinned CSP to the downloaded
			// document. Keep the dashboard's script-free CSP on live pages.
			w.Header().Set("Content-Disposition", `attachment; filename="gateway-evidence-interactive.html"`)
			_, _ = w.Write([]byte(interactive))
			return
		}
		if export {
			page.Snapshot = true
			w.Header().Set("Content-Disposition", `attachment; filename="gateway-evidence.html"`)
			_ = evidenceReport.Execute(w, page)
			return
		}
		w.WriteHeader(status)
		_ = evidenceTemplate.Execute(w, page)
	}()
	session, ok := b.usageUI.readCookie(r, usageSessionCookie)
	if !ok || session.Token == "" {
		return
	}
	page.SignedIn = true
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	visible, err := b.usageUI.visibleInstances(ctx, session.Token)
	if err != nil {
		status = http.StatusBadGateway
		page.Message = "Could not verify access to your Cloud Foundry service instances."
		return
	}
	q := r.URL.Query()
	page.Selected = q.Get("instance")
	for id, instance := range visible {
		var parts []string
		for _, part := range []string{instance.orgName, instance.spaceName, instance.Name} {
			if part != "" {
				parts = append(parts, part)
			}
		}
		page.Instances = append(page.Instances, evidenceOption{ID: id, Name: strings.Join(parts, " / ")})
	}
	sort.Slice(page.Instances, func(i, j int) bool {
		a, b := page.Instances[i], page.Instances[j]
		if a.Name == b.Name {
			return a.ID < b.ID
		}
		return a.Name < b.Name
	})
	if page.Selected == "" {
		return
	}
	instance, ok := visible[page.Selected]
	if !ok || !mcpconfig.ValidID(page.Selected) || !mcpconfig.ValidID(instance.Relationships.Space.Data.GUID) {
		status = http.StatusNotFound
		page.Message = "Service instance not found."
		return
	}
	params := url.Values{"instance": {page.Selected}, "space": {instance.Relationships.Space.Data.GUID}}
	page.InstanceName = instance.Name
	page.Interactive = b.usageUI.viewerRuntime != nil
	page.Custodian = b.usageUI.cfg.LLM.CustodianViewer
	if q.Get("download") == "encrypted" {
		id := q.Get("record")
		if !page.Custodian || !evidenceRecordID.MatchString(id) {
			status = http.StatusNotFound
			page.Message = "Capture unavailable."
			return
		}
		params.Set("record", id)
		params.Set("view", "encrypted")
		var capture mcpconfig.EncryptedCapture
		api := strings.TrimRight(b.cfg.ManagementURL, "/") + mcpconfig.EvidenceAPIPath + "?" + params.Encode()
		if err := b.managementURL(ctx, http.MethodGet, "capsule.encrypted", "", api, nil, &capture); err != nil || capture.ID != id {
			status = http.StatusNotFound
			page.Message = "Capture unavailable. It may have expired or been removed."
			return
		}
		custodian, err = renderCustodian(capture)
		if err != nil {
			status = http.StatusBadGateway
			page.Message = "Could not prepare the offline viewer."
		}
		return
	}
	if q.Has("share") {
		id := q.Get("share")
		if !evidenceRecordID.MatchString(id) {
			status = http.StatusNotFound
			page.Message = "Record not found."
			return
		}
		params.Set("record", id)
		params.Set("view", "preview")
		var item mcpconfig.EvidenceItem
		api := strings.TrimRight(b.cfg.ManagementURL, "/") + mcpconfig.EvidenceAPIPath + "?"
		if err := b.managementURL(ctx, http.MethodGet, "capsule.preview", "", api+params.Encode(), nil, &item); err != nil || item.ID != id {
			status = http.StatusNotFound
			page.Message = "Record not found."
			return
		}
		page.Review = &item
		for _, field := range []string{"time", "tools", "model", "backends", "match", "source"} {
			if slices.Contains(q["include"], field) {
				page.Fields = append(page.Fields, field)
			}
		}
		if q.Has("preview") || q.Get("download") == "redacted" {
			preview := item.Disclose(page.Fields)
			page.Preview = &preview
			if q.Get("download") == "redacted" {
				params.Set("view", "disclosure")
				params["include"] = page.Fields
				var result mcpconfig.EvidenceArtifact
				if err := b.managementURL(ctx, http.MethodGet, "capsule.disclosure", "", api+params.Encode(), nil, &result); err != nil || !validDisclosure(result, preview) {
					status = http.StatusBadGateway
					page.Message = "The signed extract did not match your preview. No file was downloaded."
					return
				}
				disclosure = &result
			}
		}
		return
	}
	if q.Get("download") == "interactive" {
		id := q.Get("record")
		if !page.Interactive || !evidenceRecordID.MatchString(id) {
			status = http.StatusNotFound
			page.Message = "Interactive report unavailable."
			return
		}
		params.Set("record", id)
		var report mcpconfig.EvidenceReport
		endpoint := strings.TrimRight(b.cfg.ManagementURL, "/") + mcpconfig.EvidenceAPIPath + "?" + params.Encode()
		if err := b.managementURL(ctx, http.MethodGet, "capsule.evidence", "", endpoint, nil, &report); err != nil {
			status = http.StatusNotFound
			page.Message = "Capsule report unavailable."
			return
		}
		interactive, err = renderInteractiveEvidence(report, id, b.usageUI.viewerRuntime)
		if err != nil {
			status = http.StatusBadGateway
			page.Message = "Could not build an interactive report."
		}
		return
	}
	if before := q.Get("before"); before != "" {
		if len(before) > 256 {
			status = http.StatusBadRequest
			page.Message = "Invalid evidence cursor."
			return
		}
		params.Set("before", before)
	}
	page.Phase, page.Tool = q.Get("phase"), strings.TrimSpace(q.Get("tool"))
	if !slices.Contains([]string{"", "planned", "observed", "confirmed", "failed"}, page.Phase) || len(page.Tool) > 128 {
		status = http.StatusBadRequest
		page.Message = "Invalid evidence filter."
		return
	}
	if page.Phase != "" {
		params.Set("phase", page.Phase)
	}
	if page.Tool != "" {
		params.Set("tool", page.Tool)
	}
	var result mcpconfig.EvidencePage
	endpoint := strings.TrimRight(b.cfg.ManagementURL, "/") + mcpconfig.EvidenceAPIPath + "?" + params.Encode()
	if err := b.managementURL(ctx, http.MethodGet, "capsule.evidence", "", endpoint, nil, &result); err != nil || result.Items == nil {
		status = http.StatusBadGateway
		page.Message = "Could not load gateway evidence."
		return
	}
	page.Items = result.Items
	for _, item := range page.Items {
		switch item.Phase {
		case "observed":
			page.Proposals++
		case "planned":
			page.Attempts++
		case "confirmed":
			page.Successes++
		case "failed":
			page.Failures++
		}
	}
	params.Del("space")
	export = q.Get("download") == "html"
	params.Set("download", "html")
	page.Download = evidencePath + "?" + params.Encode()
	if result.Next != "" {
		params.Del("download")
		params.Set("before", result.Next)
		page.Next = evidencePath + "?" + params.Encode()
	}
}
