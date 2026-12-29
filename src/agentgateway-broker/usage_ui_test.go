package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUsageTransportTrustsPrivateCAWithoutSharingManagementIdentity(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer server.Close()
	management := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: x509.NewCertPool(),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{}, nil
		},
	}}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	public, err := (usageUIConfig{TrustedCA: string(ca)}).publicTransport(management)
	if err != nil {
		t.Fatal(err)
	}
	defer public.CloseIdleConnections()
	if public.TLSClientConfig.GetClientCertificate != nil || management.TLSClientConfig.GetClientCertificate == nil ||
		!management.TLSClientConfig.RootCAs.Equal(x509.NewCertPool()) {
		t.Fatal("usage transport modified management trust or inherited its client certificate")
	}
	response, err := (&http.Client{Transport: public}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("unexpected HTTP status %d", response.StatusCode)
	}
}

func TestUsagePaginationRejectsOtherOrigins(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pagination":{"next":{"href":"https://elsewhere.test/v3/service_instances?page=2"}},"resources":[]}`))
	}))
	defer server.Close()
	api, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	u := usageUI{cfAPI: api, client: server.Client()}
	if results, err := u.visibleInstances(context.Background(), "fixture-token"); err == nil || err.Error() != "CAPI returned an invalid instance page URL" || results != nil {
		t.Fatalf("expected mismatched origin to be rejected before requesting the page; got %v, %v", results, err)
	}
}

func TestUsageDashboard(t *testing.T) {
	var tokenRequests, cfRequests, gatewayRequests atomic.Int32
	var denyAccess atomic.Bool
	var challenge string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			tokenRequests.Add(1)
			id, secret, ok := r.BasicAuth()
			if !ok || id != "usage" || secret != "client%2Bsecret" || r.Header.Get("X-CF-ENCODED-CREDENTIALS") != "true" || r.Method != "POST" || r.FormValue("code") != "temporary-code" || r.FormValue("grant_type") != "authorization_code" || r.FormValue("redirect_uri") != "https://broker.example/usage/callback" {
				t.Error("invalid UAA token request")
				w.WriteHeader(400)
				return
			}
			digest := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
				t.Error("PKCE verifier did not match authorization challenge")
			}
			write(w, 200, map[string]any{"access_token": "delegated-capi-token", "token_type": "bearer", "expires_in": 600})
		case "/v3/service_instances":
			cfRequests.Add(1)
			if r.Header.Get("Authorization") != "Bearer delegated-capi-token" {
				t.Error("CAPI did not get the user's token")
				w.WriteHeader(401)
				return
			}
			if denyAccess.Load() {
				w.WriteHeader(403)
				return
			}
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`{"pagination":{"next":null},"resources":[{"guid":"pending","name":"Pending instance","type":"managed","relationships":{"space":{"data":{"guid":"space-a"}}}}]}`))
				return
			}
			if q := r.URL.Query(); q.Get("type") != "managed" || q.Get("fields[space]") != "guid,name,relationships.organization" || q.Get("fields[space.organization]") != "guid,name" {
				t.Error("expected managed instances with expanded org and space names")
			}
			_, _ = w.Write([]byte(`{"pagination":{"next":{"href":"/v3/service_instances?type=managed&page=2"}},"resources":[
				{"guid":"allowed","name":"<script>allowed</script>","type":"managed","relationships":{"space":{"data":{"guid":"space-a"}}}},
				{"guid":"other","name":"Other installation","type":"managed","relationships":{"space":{"data":{"guid":"space-a"}}}},
				{"guid":"stale","name":"Wrong space","type":"managed","relationships":{"space":{"data":{"guid":"space-b"}}}},
				{"guid":"non-inference","name":"MCP only","type":"managed","relationships":{"space":{"data":{"guid":"space-a"}}}}],
				"included":{"spaces":[{"guid":"space-a","name":"Demo Space","relationships":{"organization":{"data":{"guid":"org-a"}}}}],
				"organizations":[{"guid":"org-a","name":"Lab Org"}]}}`))
		case "/api/config/resources/llm.apiKey":
			gatewayRequests.Add(1)
			resources := []Resource{}
			for _, id := range []string{"allowed", "pending", "other", "stale", "hidden"} {
				installation := "local"
				if id == "other" {
					installation = "elsewhere"
				}
				resources = append(resources, Resource{Value: Key{Key: "gateway-api-secret", Metadata: map[string]any{
					"name": "cf-" + id, labelPrefix + "instance": id, labelPrefix + "installation": installation, labelPrefix + "space": "space-a",
				}}})
			}
			write(w, 200, map[string]any{"resources": resources})
		case "/api/budgets/status":
			gatewayRequests.Add(1)
			_, _ = w.Write([]byte(`{"budgets":[
				{"apiKeyName":"cf-allowed","name":"instance-spend","limit":{"unit":"USD","amount":"10"},"usage":{"used":"1.23","remaining":"8.77"},"window":{"end":4102444800000}},
				{"apiKeyName":"cf-hidden","name":"instance-spend","limit":{"unit":"USD","amount":"20"},"usage":{"used":"987654.321"}}]}`))
		case "/internal/evidence":
			if r.URL.Query().Get("instance") != "allowed" || r.URL.Query().Get("space") != "space-a" || r.Header.Get("Authorization") != "" {
				t.Error("evidence management request did not use the authorized scope")
			}
			if r.URL.Query().Get("view") == "preview" {
				write(w, 200, map[string]any{"id": strings.Repeat("a", 64), "phase": "observed", "model": "private-model", "calls": []any{map[string]string{"Name": "echo", "ArgumentsDigest": "hidden-digest"}}})
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"id":"fixture-capsule","observed_at":"2026-01-02T03:04:05Z","phase":"observed","model":"fixture","calls_total":2,"calls":[{"ID":"call_echo","Name":"echo"}]}],"next":"fixture-cursor"}`))
		default:
			w.WriteHeader(404)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Header.Get("Authorization") != "" {
			t.Error("gateway received a UAA credential")
		}
	}))
	defer server.Close()
	cfg := usageUIConfig{UAAURL: server.URL, CFAPIURL: server.URL, ClientID: "usage", ClientSecret: "client+secret", RedirectURL: "https://broker.example/usage/callback", SessionKey: strings.Repeat("12", 32), LLM: llmDashboardConfig{Usage: true, Evidence: true}}
	u, err := newUsageUI(cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	b := &Broker{cfg: Config{Installation: "local", ManagementURL: server.URL, Username: "osb", Password: "osb-secret"}, client: server.Client(), usageUI: u}
	request := func(b *Broker, method, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://broker.example"+path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		b.ServeHTTP(w, r)
		return w
	}
	if w := request(b, "GET", "/", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Sign in with Cloud Foundry") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("initial page: %d %s", w.Code, w.Body)
	}
	if w := request(b, "GET", "/", nil); !strings.Contains(w.Body.String(), `href="`+usageCSSPath+`"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "style-src 'self'") {
		t.Fatal("dashboard does not link to its local stylesheet")
	}
	if w := request(b, "GET", usageCSSPath, nil); w.Code != 200 || w.Header().Get("Content-Type") != "text/css; charset=utf-8" || !strings.Contains(w.Body.String(), "tailwindcss v4.") {
		t.Fatalf("embedded stylesheet unavailable: %d", w.Code)
	}
	if w := request(b, "HEAD", usageCSSPath, nil); w.Code != 200 || w.Header().Get("Content-Length") == "" || w.Body.Len() != 0 {
		t.Fatalf("invalid stylesheet HEAD response: %d", w.Code)
	}
	if w := request(b, "GET", evidencePath+"?instance=allowed", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Sign in with Cloud Foundry") || strings.Contains(w.Body.String(), "fixture-capsule") {
		t.Fatalf("unauthenticated evidence response: %d %s", w.Code, w.Body)
	}
	if w := request(b, "GET", usageCSVPath, nil); w.Code != 401 {
		t.Fatalf("CSV downloaded without login: %d", w.Code)
	}
	login := request(b, "GET", usageLoginPath, nil)
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 303 || location.Path != "/oauth/authorize" {
		t.Fatalf("login redirect: %d %v", login.Code, location)
	}
	q := location.Query()
	challenge = q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || challenge == "" || q.Get("scope") != "cloud_controller.read" || location.Host != u.cfAPI.Host {
		t.Fatalf("invalid authorize URL: %v", location)
	}
	flow := login.Result().Cookies()[0]
	if w := request(b, "GET", usageCallbackPath+"?state=wrong&code=temporary-code", flow); w.Code != 400 || tokenRequests.Load() != 0 {
		t.Fatal("callback with incorrect state reached UAA")
	}
	callback := request(b, "GET", usageCallbackPath+"?state="+url.QueryEscape(q.Get("state"))+"&code=temporary-code", flow)
	if callback.Code != 303 || callback.Header().Get("Location") != "/" || tokenRequests.Load() != 1 {
		t.Fatalf("callback: %d %s", callback.Code, callback.Body)
	}
	var session *http.Cookie
	for _, cookie := range callback.Result().Cookies() {
		if cookie.Name == usageSessionCookie {
			session = cookie
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.MaxAge > 600 || strings.Contains(session.Value, "delegated-capi-token") {
		t.Fatal("missing or unsafe session cookie")
	}
	// Another replica can read the session, while OSB routes retain Basic auth.
	replica := *b
	replica.usageUI, err = newUsageUI(cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if w := request(&replica, "GET", "/v2/catalog", session); w.Code != 401 {
		t.Fatalf("UI cookie authenticated OSB: %d", w.Code)
	}
	osb := httptest.NewRequest("GET", "https://broker.example/v2/catalog", nil)
	osb.SetBasicAuth("osb", "osb-secret")
	osb.Header.Set("X-Broker-API-Version", "2.15")
	w := httptest.NewRecorder()
	b.ServeHTTP(w, osb)
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
		t.Fatalf("OSB catalog failed: %d", w.Code)
	}
	w = request(&replica, "GET", "/", session)
	if w.Code != 200 || cfRequests.Load() != 2 || gatewayRequests.Load() != 2 {
		t.Fatalf("dashboard did not finish loading: %d %s", w.Code, w.Body)
	}
	for _, expected := range []string{"&lt;script&gt;allowed&lt;/script&gt;", `<td class="numeric">`, "1.23", "8.77", "Pending instance", "Budget status not available yet", "Lab Org", "Demo Space",
		`<small>Instance GUID: allowed`, `<small>Organization GUID: org-a`, `<small>Space GUID: space-a`,
		`<time datetime="2100-01-01T00:00:00Z">`, `<small>01 Jan 2100, 00:00:00 UTC`, `href="/evidence?instance=allowed"`,
		`name="filter_org"`, `name="filter_percent"`, `<progress class="low" value="12.300000"`, "Showing 1–2 of 2 instances", `aria-label="Scrollable usage table"`} {
		if !strings.Contains(w.Body.String(), expected) {
			t.Errorf("dashboard missing %q", expected)
		}
	}
	for _, excluded := range []string{"<script>", "Other installation", "Wrong space", "MCP only", "987654.321", "gateway-api-secret", "delegated-capi-token"} {
		if strings.Contains(w.Body.String(), excluded) {
			t.Errorf("dashboard disclosed %q", excluded)
		}
	}
	csvResponse := request(&replica, "GET", usageCSVPath+"?filter_org=missing&page=2", session)
	records, err := csv.NewReader(csvResponse.Body).ReadAll()
	if csvResponse.Code != 200 || csvResponse.Header().Get("Content-Disposition") != `attachment; filename="inference-usage.csv"` ||
		err != nil || len(records) != 3 || records[1][0] != "<script>allowed</script>" || records[1][7] != "2100-01-01T00:00:00Z" || records[2][0] != "Pending instance" {
		t.Fatalf("CSV should include both accessible rows and ignore table state: %d, %v, %v", csvResponse.Code, records, err)
	}
	if len(records[0]) != 11 || strings.Join(records[0][8:], ",") != "Instance GUID,Organization GUID,Space GUID" || strings.Join(records[1][8:], ",") != "allowed,org-a,space-a" {
		t.Fatalf("CSV missing the instance, organization, or space GUID: %v", records)
	}
	if w := request(&replica, "GET", evidencePath+"?instance=hidden", session); w.Code != 404 || strings.Contains(w.Body.String(), "fixture-capsule") {
		t.Fatalf("inaccessible evidence response: %d %s", w.Code, w.Body)
	}
	if w := request(&replica, "GET", evidencePath+"?instance=allowed&space=forged", session); w.Code != 200 || !strings.Contains(w.Body.String(), "1 of 2 tool calls listed") || !strings.Contains(w.Body.String(), "fixture-cursor") || strings.Contains(w.Body.String(), "<script>") {
		t.Fatalf("authorized evidence response: %d %s", w.Code, w.Body)
	}
	if w := request(&replica, "GET", evidencePath+"?instance=allowed&download=html", session); w.Code != 200 || w.Header().Get("Content-Disposition") != `attachment; filename="gateway-evidence.html"` || !strings.Contains(w.Body.String(), "fixture-capsule") || strings.Contains(w.Body.String(), `href="/usage/assets/`) {
		t.Fatalf("offline evidence response: %d %s", w.Code, w.Body)
	}
	share := evidencePath + "?instance=allowed&share=" + strings.Repeat("a", 64) + "&include=tools&preview=1"
	w = request(&replica, "GET", share, session)
	_, preview, found := strings.Cut(w.Body.String(), "What the recipient will see")
	if w.Code != 200 || !found || !strings.Contains(preview, "echo") || strings.Contains(preview, "private-model") || strings.Contains(preview, "hidden-digest") {
		t.Fatalf("bad disclosure preview: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), `type="checkbox"`) || !strings.Contains(preview, "Edit selected fields") || !strings.Contains(preview, `name="include" value="tools"`) {
		t.Fatal("download must be tied to an immutable field preview")
	}
	edit := strings.TrimSuffix(share, "&preview=1")
	w = request(&replica, "GET", edit, session)
	if !strings.Contains(w.Body.String(), `value="tools" checked`) || strings.Contains(w.Body.String(), `value="redacted"`) {
		t.Fatal("editing should preserve selections but require a new preview")
	}
	w = request(&replica, "GET", strings.Replace(share, "include=tools&", "", 1), session)
	if strings.Contains(w.Body.String(), "echo") || strings.Contains(w.Body.String(), `name="include"`) || !strings.Contains(w.Body.String(), `value="redacted"`) {
		t.Fatal("clearing the last field should leave a phase-only download")
	}
	if w := request(&replica, "GET", strings.Replace(share, "allowed", "hidden", 1)+"&download=redacted", session); w.Code != 404 || w.Header().Get("Content-Disposition") != "" {
		t.Fatal("unauthorized disclosure")
	}
	evidenceOnly := *b
	ui := *u
	ui.cfg.LLM.Usage = false
	evidenceOnly.usageUI = &ui
	if w := request(&evidenceOnly, "GET", "/", nil); w.Code != 303 || w.Header().Get("Location") != evidencePath {
		t.Fatalf("evidence-only landing route: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := request(&evidenceOnly, "GET", usageCSVPath, session); w.Code != 404 {
		t.Fatalf("usage export exposed when dashboard.llm.usage is disabled: %d", w.Code)
	}
	denyAccess.Store(true)
	if w := request(b, "GET", "/", session); w.Code != 403 || gatewayRequests.Load() != 4 || strings.Contains(w.Body.String(), "Pending instance") {
		t.Fatal("failed CAPI authorization did not fail closed")
	}
	if w := request(b, "POST", usageLogoutPath, session); w.Code != 303 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("sign-out did not clear the session")
	}
}

func TestUsageRemaining(t *testing.T) {
	for _, tt := range []struct {
		remaining time.Duration
		label     string
	}{
		{3*24*time.Hour + time.Second, "3 days remaining"},
		{time.Hour, "1 hour remaining"},
		{59 * time.Minute, "59 minutes remaining"},
		{time.Minute, "1 minute remaining"},
		{12 * time.Second, "Less than a minute"},
		{0, "Window ended"},
	} {
		if got := usageRemaining(tt.remaining); got != tt.label {
			t.Errorf("remaining %s: got %q, want %q", tt.remaining, got, tt.label)
		}
	}
}

func TestUsageTableSortAndFilter(t *testing.T) {
	row := func(name, guid, org, space, used, limit string, end int64) usageRow {
		b := &usageBudget{}
		b.Usage.Used, b.Limit.Amount, b.Window.End = used, limit, &end
		return usageRow{Name: name, GUID: guid, Org: org, Space: space, Budget: b}
	}
	rows := []usageRow{
		row("A", "a", "Lab", "Demo", "2", "4", 200),
		row("B", "b", "Lab", "Demo", "10", "20", 100),
		row("C", "c", "Other", "Demo", "0.01", "1", 300),
		{Name: "D", GUID: "d", Org: "Lab", Space: "Demo"},
	}
	for _, tt := range []struct{ sort, first, second string }{
		{"used:asc", "A", "B"}, {"used:desc", "B", "A"}, {"window:asc", "B", "A"}, {"percent:desc", "A", "B"},
	} {
		table := newUsageTable(rows, url.Values{"sort": {tt.sort}, "filter_org": {"lAB"}, "filter_space": {"demo"}})
		if len(table.Rows) != 3 || table.Total != 4 || table.Rows[0][0].Text != tt.first || table.Rows[1][0].Text != tt.second || table.Rows[2][0].Text != "D" || table.Sort != tt.sort {
			t.Errorf("unexpected filtered order for %q: %+v", tt.sort, table.Rows)
		}
	}
	if got := newUsageTable(rows, url.Values{"filter_percent": {"50%"}}); len(got.Rows) != 2 {
		t.Fatal("percentage column did not filter as displayed")
	}
}

func TestUsagePercentMeter(t *testing.T) {
	for _, tt := range []struct{ used, text, tone, meter string }{
		{"0", "0%", "low", "0.000000"}, {"50", "50%", "medium", "50.000000"},
		{"80", "80%", "near", "80.000000"}, {"120", "120%", "full", "100"},
	} {
		used, _ := new(big.Rat).SetString(tt.used)
		if got := usagePercent(used, big.NewRat(100, 1)); got.Text != tt.text || got.Tone != tt.tone || got.Meter != tt.meter {
			t.Errorf("wrong percentage for %s: %+v", tt.used, got)
		}
	}
	if got := usagePercent(big.NewRat(1, 1), big.NewRat(0, 1)); got.Meter != "" {
		t.Fatal("meter shown for zero limit")
	}
}

func TestUsageTablePagination(t *testing.T) {
	var rows []usageRow
	for i := 1; i <= 350; i++ {
		org := "Other"
		if i <= 57 {
			org = "Lab & Demo"
		}
		name := fmt.Sprintf("instance-%03d", i)
		rows = append(rows, usageRow{Name: name, GUID: name, Org: org})
	}
	q := url.Values{"filter_org": {"Lab & Demo"}, "filter_instance": {"instance"}, "sort": {"instance:desc"}, "page": {"2"}}
	page := func() usageTable {
		table := newUsageTable(rows, q)
		table.paginate(q.Get("page"))
		return table
	}
	table := page()
	if table.Total != 350 || table.Filtered != 57 || table.Pages != 3 || table.Page != 2 || table.First != 26 || table.Last != 50 || len(table.Rows) != 25 ||
		table.Rows[0][0].Text != "instance-032" || table.Rows[24][0].Text != "instance-008" {
		t.Fatal("expected globally filtered and sorted rows 26–50 of 57")
	}
	for href, expected := range map[string]string{table.Previous: "1", table.Next: "3"} {
		u, err := url.Parse(href)
		if err != nil || u.Path != "/" || u.Query().Get("page") != expected || u.Query().Get("sort") != "instance:desc" || u.Query().Get("filter_org") != "Lab & Demo" {
			t.Errorf("unexpected page link %q", href)
		}
	}
	for _, filter := range table.Filters {
		if filter.Label == "Organization" {
			u, err := url.Parse(filter.Remove)
			if err != nil || u.Query().Has("filter_org") || u.Query().Has("page") || u.Query().Get("sort") != "instance:desc" || u.Query().Get("filter_instance") != "instance" {
				t.Fatalf("removing one filter should preserve others and reset the page: %q", filter.Remove)
			}
		}
	}
	q.Set("page", "100")
	if last := page(); last.Page != 3 || last.Next != "" || len(last.Rows) != 7 {
		t.Fatal("page past the end should show the last partial page")
	}
	q.Set("page", "invalid")
	if first := page(); first.Page != 1 || first.Previous != "" || len(first.Rows) != 25 {
		t.Fatal("invalid page should show the first page")
	}
	q.Set("filter_org", "missing")
	if empty := page(); empty.Filtered != 0 || empty.Next != "" || empty.Previous != "" {
		t.Fatal("empty results should have no page navigation")
	}
	rows[0].Name = "=1+1"
	w := httptest.NewRecorder()
	writeUsageCSV(w, newUsageTable(rows, nil))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil || len(records) != 351 || records[1][0] != "'=1+1" {
		t.Fatalf("CSV should include all 350 rows and escape formulas: %d rows, %v", len(records), err)
	}
}
