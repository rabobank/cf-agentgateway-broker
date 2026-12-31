package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	usageLoginPath     = "/usage/login"
	usageCallbackPath  = "/usage/callback"
	usageLogoutPath    = "/usage/logout"
	usageCSVPath       = "/usage/export.csv"
	usageCSSPath       = "/usage/assets/usage.css"
	evidencePath       = "/evidence"
	usageFlowCookie    = "__Host-agw-usage-flow"
	usageSessionCookie = "__Host-agw-usage-session"
)

//go:embed usageui/*.html usageui/usage.css
var usageAssets embed.FS

var usagePageTemplate = template.Must(template.ParseFS(usageAssets, "usageui/index.html", "usageui/nav.html"))
var usageStylesheet = mustReadUsageAsset("usageui/usage.css")

func mustReadUsageAsset(name string) []byte {
	data, err := usageAssets.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return data
}

type usageUIConfig struct {
	UAAURL       string             `json:"uaa_url"`
	CFAPIURL     string             `json:"cf_api_url"`
	ClientID     string             `json:"client_id"`
	ClientSecret string             `json:"client_secret"`
	RedirectURL  string             `json:"redirect_url"`
	SessionKey   string             `json:"session_key"`
	TrustedCA    string             `json:"trusted_ca,omitempty"`
	LLM          llmDashboardConfig `json:"llm,omitempty"`
}

type llmDashboardConfig struct {
	CustodianViewer     bool `json:"custodian_viewer,omitempty"`
	Usage               bool `json:"usage,omitempty"`
	Evidence            bool `json:"evidence,omitempty"`
	InteractiveEvidence bool `json:"interactive_evidence,omitempty"`
}

func (c usageUIConfig) publicTransport(transport *http.Transport) (*http.Transport, error) {
	public := transport.Clone()
	public.TLSClientConfig.GetClientCertificate = nil
	if c.TrustedCA != "" {
		roots := public.TLSClientConfig.RootCAs
		if roots != nil {
			roots = roots.Clone()
		} else {
			var err error
			roots, err = x509.SystemCertPool()
			if err != nil {
				return nil, fmt.Errorf("load system trust for dashboard: %w", err)
			}
		}
		if !roots.AppendCertsFromPEM([]byte(c.TrustedCA)) {
			return nil, errors.New("dashboard.trusted_ca contains no PEM certificates")
		}
		public.TLSClientConfig.RootCAs = roots
	}
	return public, nil
}

type usageUI struct {
	cfg           usageUIConfig
	client        *http.Client
	cfAPI         *url.URL
	seal          cipher.AEAD
	csrf          *http.CrossOriginProtection
	viewerRuntime []byte
}

func newUsageUI(cfg usageUIConfig, client *http.Client) (*usageUI, error) {
	if cfg.LLM.CustodianViewer && !cfg.LLM.Evidence {
		return nil, errors.New("dashboard.llm.custodian_viewer requires dashboard.llm.evidence")
	}
	for _, field := range []struct{ name, value, path string }{
		{"uaa_url", cfg.UAAURL, ""}, {"cf_api_url", cfg.CFAPIURL, ""},
		{"redirect_url", cfg.RedirectURL, usageCallbackPath},
	} {
		u, err := url.Parse(field.value)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" ||
			(field.path != "" && u.Path != field.path) || (field.path == "" && u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("dashboard.%s requires an HTTPS URL with path %q and no credentials, query or fragment", field.name, field.path)
		}
	}
	if strings.TrimSpace(cfg.ClientID) == "" || cfg.ClientSecret == "" {
		return nil, errors.New("dashboard requires a UAA client_id and client_secret")
	}
	key, err := hex.DecodeString(cfg.SessionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("dashboard.session_key must be a 32-byte hexadecimal key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	seal, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	cfAPI, _ := url.Parse(cfg.CFAPIURL)
	u := &usageUI{cfg: cfg, client: client, cfAPI: cfAPI, seal: seal, csrf: http.NewCrossOriginProtection()}
	if cfg.LLM.InteractiveEvidence {
		if !cfg.LLM.Evidence {
			return nil, errors.New("dashboard.llm.interactive_evidence requires dashboard.llm.evidence")
		}
		u.viewerRuntime, err = loadEvidenceRuntime()
		if err != nil {
			return nil, fmt.Errorf("load interactive evidence viewer: %w", err)
		}
	}
	return u, nil
}

type usageCookie struct {
	Expires  int64  `json:"exp"`
	State    string `json:"state,omitempty"`
	Verifier string `json:"verifier,omitempty"`
	Token    string `json:"token,omitempty"`
}

func (u *usageUI) setCookie(w http.ResponseWriter, name string, value usageCookie, age time.Duration) bool {
	value.Expires = time.Now().Add(age).Unix()
	data, err := json.Marshal(value)
	if err != nil {
		return false
	}
	encoded := base64.RawURLEncoding.EncodeToString(u.seal.Seal(nil, nil, data, []byte(name)))
	if len(encoded) > 3800 {
		return false
	}
	http.SetCookie(w, usageBrowserCookie(name, encoded, max(1, int(age/time.Second))))
	return true
}

func (u *usageUI) readCookie(r *http.Request, name string) (usageCookie, bool) {
	var value usageCookie
	c, err := r.Cookie(name)
	if err != nil || len(c.Value) > 3800 {
		return value, false
	}
	data, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return value, false
	}
	plain, err := u.seal.Open(nil, nil, data, []byte(name))
	if err != nil || json.Unmarshal(plain, &value) != nil || time.Now().Unix() >= value.Expires {
		return usageCookie{}, false
	}
	return value, true
}

func usageBrowserCookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, MaxAge: maxAge, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func usageRedirect(w http.ResponseWriter, destination string) {
	w.Header().Set("Location", destination)
	w.WriteHeader(http.StatusSeeOther)
}

func (u *usageUI) login(w http.ResponseWriter) {
	state := base64.RawURLEncoding.EncodeToString(randomUsageBytes())
	verifier := base64.RawURLEncoding.EncodeToString(randomUsageBytes())
	if !u.setCookie(w, usageFlowCookie, usageCookie{State: state, Verifier: verifier}, 5*time.Minute) {
		http.Error(w, "Could not start sign-in.", http.StatusInternalServerError)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {u.cfg.ClientID}, "redirect_uri": {u.cfg.RedirectURL}, "response_type": {"code"},
		"scope": {"cloud_controller.read"}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	usageRedirect(w, strings.TrimRight(u.cfg.UAAURL, "/")+"/oauth/authorize?"+q.Encode())
}

func randomUsageBytes() []byte {
	b := make([]byte, 32)
	// crypto/rand.Read always fills the buffer or terminates the process.
	_, _ = rand.Read(b)
	return b
}

func (u *usageUI) callback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, usageBrowserCookie(usageFlowCookie, "", -1))
	flow, ok := u.readCookie(r, usageFlowCookie)
	q := r.URL.Query()
	if !ok || q.Get("error") != "" || len(q["code"]) != 1 || q.Get("code") == "" || len(q["state"]) != 1 || subtle.ConstantTimeCompare([]byte(flow.State), []byte(q.Get("state"))) != 1 {
		renderUsage(w, http.StatusBadRequest, usagePage{Message: "Sign-in could not be completed. Please try again."})
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {u.cfg.RedirectURL}, "code_verifier": {flow.Verifier}}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, strings.TrimRight(u.cfg.UAAURL, "/")+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		renderUsage(w, http.StatusBadGateway, usagePage{Message: "Could not reach the sign-in service."})
		return
	}
	req.SetBasicAuth(url.QueryEscape(u.cfg.ClientID), url.QueryEscape(u.cfg.ClientSecret))
	req.Header.Set("X-CF-ENCODED-CREDENTIALS", "true")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := u.fetch(req, &token); err != nil {
		var response *apiError
		if errors.As(err, &response) {
			log.Printf("usage UI: UAA token exchange returned HTTP %d", response.status)
		} else {
			log.Printf("usage UI: UAA token exchange: %v", err)
		}
		renderUsage(w, http.StatusBadGateway, usagePage{Message: "The sign-in service did not issue a usable session. Please try again."})
		return
	}
	if token.AccessToken == "" || !strings.EqualFold(token.TokenType, "bearer") || token.ExpiresIn <= 0 {
		log.Print("usage UI: UAA token response missing usable bearer credentials")
		renderUsage(w, http.StatusBadGateway, usagePage{Message: "The sign-in service did not issue a usable session. Please try again."})
		return
	}
	age := time.Duration(min(token.ExpiresIn, 30*60)) * time.Second
	if !u.setCookie(w, usageSessionCookie, usageCookie{Token: token.AccessToken}, age) {
		renderUsage(w, http.StatusBadGateway, usagePage{Message: "The sign-in service issued a token too large for this dashboard. Contact your operator."})
		return
	}
	usageRedirect(w, "/")
}

func (u *usageUI) fetch(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := u.client.Do(req)
	if err != nil {
		return fmt.Errorf("upstream request failed: %w", transportCause(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &apiError{resp.StatusCode, "usage UI upstream rejected request"}
	}
	d := json.NewDecoder(io.LimitReader(resp.Body, 4<<20))
	if err := d.Decode(out); err != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("usage UI invalid upstream response")
	}
	return nil
}

func (b *Broker) serveUsageUI(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	if path == usageCSVPath && !b.usageUI.cfg.LLM.Usage {
		http.NotFound(w, r)
		return true
	}
	if path == usageCSSPath {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return true
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, "usage.css", time.Time{}, bytes.NewReader(usageStylesheet))
		return true
	}
	if path != "/" && path != usageLoginPath && path != usageCallbackPath && path != usageLogoutPath && path != usageCSVPath && (path != evidencePath || !b.usageUI.cfg.LLM.Evidence) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	method := http.MethodGet
	if path == usageLogoutPath {
		method = http.MethodPost
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return true
	}
	u := b.usageUI
	switch path {
	case usageLoginPath:
		u.login(w)
	case usageCallbackPath:
		u.callback(w, r)
	case evidencePath:
		b.evidenceDashboard(w, r)
	case "/":
		if !u.cfg.LLM.Usage {
			usageRedirect(w, evidencePath)
			break
		}
		b.usageDashboard(w, r)
	case usageLogoutPath:
		if u.csrf.Check(r) != nil {
			http.Error(w, "Forbidden.", http.StatusForbidden)
			break
		}
		http.SetCookie(w, usageBrowserCookie(usageSessionCookie, "", -1))
		http.SetCookie(w, usageBrowserCookie(usageFlowCookie, "", -1))
		usageRedirect(w, "/")
	default:
		b.usageDashboard(w, r)
	}
	return true
}

type usageCFInstance struct {
	GUID          string
	Name          string
	Type          string
	Relationships struct {
		Space struct{ Data struct{ GUID string } }
	}
	spaceName, orgName, orgGUID string
}

func (u *usageUI) visibleInstances(ctx context.Context, token string) (map[string]usageCFInstance, error) {
	const path = "/v3/service_instances"
	query := url.Values{"type": {"managed"}, "per_page": {"200"},
		"fields[space]": {"guid,name,relationships.organization"}, "fields[space.organization]": {"guid,name"}}
	endpoint := u.cfAPI.ResolveReference(&url.URL{Path: path, RawQuery: query.Encode()})
	instances := map[string]usageCFInstance{}
	type space struct {
		GUID, Name    string
		Relationships struct {
			Organization struct{ Data struct{ GUID string } }
		}
	}
	spaces := map[string]space{}
	orgs := map[string]string{}
	seen := map[string]bool{}
	for endpoint != nil {
		if seen[endpoint.String()] {
			return nil, errors.New("CAPI repeated an instance page")
		}
		seen[endpoint.String()] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		var page struct {
			Resources  []usageCFInstance
			Pagination *struct{ Next *struct{ Href string } }
			Included   struct {
				Spaces        []space
				Organizations []struct{ GUID, Name string }
			}
		}
		if err := u.fetch(req, &page); err != nil {
			return nil, err
		}
		if page.Resources == nil || page.Pagination == nil {
			return nil, errors.New("CAPI returned an incomplete instance page")
		}
		for _, instance := range page.Resources {
			if instance.Type == "managed" && resourceID.MatchString(instance.GUID) && instance.Relationships.Space.Data.GUID != "" {
				instances[instance.GUID] = instance
			}
		}
		for _, s := range page.Included.Spaces {
			if s.GUID != "" {
				spaces[s.GUID] = s
			}
		}
		for _, org := range page.Included.Organizations {
			if org.GUID != "" {
				orgs[org.GUID] = org.Name
			}
		}
		if page.Pagination.Next == nil {
			break
		}
		next, err := endpoint.Parse(page.Pagination.Next.Href)
		if err != nil || next.User != nil || next.Scheme != u.cfAPI.Scheme || !strings.EqualFold(next.Host, u.cfAPI.Host) || next.EscapedPath() != path || next.Fragment != "" {
			return nil, errors.New("CAPI returned an invalid instance page URL")
		}
		endpoint = next
	}
	for guid, instance := range instances {
		s := spaces[instance.Relationships.Space.Data.GUID]
		instance.spaceName = s.Name
		instance.orgGUID = s.Relationships.Organization.Data.GUID
		instance.orgName = orgs[instance.orgGUID]
		instances[guid] = instance
	}
	return instances, nil
}

type usageBudget struct {
	APIKeyName string
	Name       string
	Limit      struct{ Unit, Amount string }
	Usage      struct{ Used, Remaining string }
	Window     struct{ End *int64 }
}

type usageRow struct {
	Name, GUID, Org, Space string
	OrgGUID, SpaceGUID     string
	Budget                 *usageBudget
}

func (b *Broker) instanceUsage(ctx context.Context, visible map[string]usageCFInstance) ([]usageRow, error) {
	if len(visible) == 0 {
		return nil, nil
	}
	// Read only the metadata needed to match visible instances to this installation.
	var keys struct {
		Resources []struct {
			Value struct{ Metadata map[string]any }
		}
	}
	if err := b.gateway(ctx, http.MethodGet, "", nil, &keys); err != nil {
		return nil, err
	}
	if keys.Resources == nil {
		return nil, errors.New("gateway returned an incomplete key list")
	}
	rows := map[string]usageRow{}
	names := map[string]int{}
	for _, key := range keys.Resources {
		m := key.Value.Metadata
		name, _ := m["name"].(string)
		names[name]++
		id, _ := m[labelPrefix+"instance"].(string)
		instance, ok := visible[id]
		if ok && name == "cf-"+id && m[labelPrefix+"installation"] == b.cfg.Installation &&
			m[labelPrefix+"space"] == instance.Relationships.Space.Data.GUID {
			rows[name] = usageRow{Name: instance.Name, GUID: id, Org: instance.orgName, Space: instance.spaceName,
				OrgGUID: instance.orgGUID, SpaceGUID: instance.Relationships.Space.Data.GUID}
		}
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var status struct{ Budgets []usageBudget }
	endpoint := strings.TrimRight(b.cfg.ManagementURL, "/") + "/api/budgets/status"
	if err := b.managementURL(ctx, http.MethodGet, "budget.status", "", endpoint, nil, &status); err != nil {
		return nil, err
	}
	if status.Budgets == nil {
		return nil, errors.New("gateway returned an incomplete budget list")
	}
	counts := map[string]int{}
	for i := range status.Budgets {
		budget := &status.Budgets[i]
		row, ok := rows[budget.APIKeyName]
		if !ok || names[budget.APIKeyName] != 1 || budget.Name != "instance-spend" {
			continue
		}
		counts[budget.APIKeyName]++
		row.Budget = nil
		if counts[budget.APIKeyName] == 1 && budget.Limit.Unit == "USD" {
			row.Budget = budget
		}
		rows[budget.APIKeyName] = row
	}
	result := make([]usageRow, 0, len(rows))
	for _, row := range rows {
		result = append(result, row)
	}
	return result, nil
}

func (b *Broker) usageDashboard(w http.ResponseWriter, r *http.Request) {
	export := r.URL.Path == usageCSVPath
	evidence := b.usageUI.cfg.LLM.Evidence
	session, ok := b.usageUI.readCookie(r, usageSessionCookie)
	if !ok || session.Token == "" {
		if export {
			http.Error(w, "Sign in to download usage.", http.StatusUnauthorized)
			return
		}
		renderUsage(w, http.StatusOK, usagePage{UsageAI: true, Evidence: evidence})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	visible, err := b.usageUI.visibleInstances(ctx, session.Token)
	if err != nil {
		var response *apiError
		if errors.As(err, &response) && (response.status == http.StatusUnauthorized || response.status == http.StatusForbidden) {
			http.SetCookie(w, usageBrowserCookie(usageSessionCookie, "", -1))
			renderUsage(w, http.StatusForbidden, usagePage{UsageAI: true, Evidence: evidence, Message: "Cloud Foundry denied access. Sign in again or contact your operator if this continues."})
			return
		}
		renderUsage(w, http.StatusBadGateway, usagePage{SignedIn: true, UsageAI: true, Evidence: evidence, Message: "Could not load your service instances from Cloud Foundry.", Retry: "/?" + r.URL.Query().Encode()})
		return
	}
	rows, err := b.instanceUsage(ctx, visible)
	if err != nil {
		renderUsage(w, http.StatusBadGateway, usagePage{SignedIn: true, UsageAI: true, Evidence: evidence, Message: "Could not load gateway usage.", Retry: "/?" + r.URL.Query().Encode()})
		return
	}
	if export {
		// Exports include every authorized row, regardless of table filters or page.
		writeUsageCSV(w, newUsageTable(rows, nil))
		return
	}
	table := newUsageTable(rows, r.URL.Query())
	table.paginate(r.URL.Query().Get("page"))
	renderUsage(w, http.StatusOK, usagePage{SignedIn: true, UsageAI: true, Evidence: evidence, Table: table})
}

type usagePage struct {
	SignedIn   bool
	UsageAI    bool
	Evidence   bool
	OnEvidence bool
	Message    string
	Retry      string
	Table      usageTable
}

type usageColumn struct {
	Key, Label, Filter, Direction, NextSort string
	Numeric                                 bool
}

type usageFilter struct{ Label, Value, Remove string }

type usageCell struct {
	Text, Detail string
	Meter, Tone  string
	Tooltip      string
	Datetime     string
	numeric      *big.Rat
}

type usageTable struct {
	Columns                  []usageColumn
	Filters                  []usageFilter
	Rows                     [][]usageCell
	Sort                     string
	Total, Filtered          int
	First, Last, Page, Pages int
	Previous, Next           string
}

func newUsageTable(rows []usageRow, query url.Values) usageTable {
	return usageTableAt(rows, query, time.Now())
}

func usageTableAt(rows []usageRow, query url.Values, now time.Time) usageTable {
	table := usageTable{Total: len(rows)}
	sortKey, direction, _ := strings.Cut(query.Get("sort"), ":")
	descending := direction == "desc"
	sortIndex := 0
	for i, v := range [][2]string{{"instance", "Service instance"}, {"org", "Organization"}, {"space", "Space"},
		{"used", "Used (USD)"}, {"remaining", "Remaining (USD)"}, {"limit", "Limit (USD)"}, {"percent", "Budget used (%)"}, {"window", "Window ends"},
		{"instance_guid", "Instance GUID"}, {"org_guid", "Organization GUID"}, {"space_guid", "Space GUID"}} {
		if v[0] == sortKey {
			sortIndex = i
		}
		table.Columns = append(table.Columns, usageColumn{Key: v[0], Label: v[1], Filter: strings.TrimSpace(query.Get("filter_" + v[0])), NextSort: v[0] + ":asc", Numeric: i >= 3 && i <= 6})
	}
	active := &table.Columns[sortIndex]
	if active.Key == sortKey && descending {
		active.Direction, table.Sort = "descending", active.Key+":desc"
	} else {
		descending = false
		active.Direction, table.Sort, active.NextSort = "ascending", active.Key+":asc", active.Key+":desc"
	}
	for _, col := range table.Columns {
		if col.Filter != "" {
			values := table.query()
			values.Del("filter_" + col.Key)
			table.Filters = append(table.Filters, usageFilter{Label: col.Label, Value: col.Filter, Remove: "/?" + values.Encode()})
		}
	}
	for _, row := range rows {
		cells := []usageCell{{Text: row.Name, Detail: row.GUID, Tooltip: "Instance GUID: " + row.GUID}, {Text: row.Org}, {Text: row.Space}, {}, {}, {}, {}, {Text: "Budget status not available yet"},
			{Text: row.GUID}, {Text: row.OrgGUID}, {Text: row.SpaceGUID}}
		if row.OrgGUID != "" {
			cells[1].Tooltip = "Organization GUID: " + row.OrgGUID
		}
		if row.SpaceGUID != "" {
			cells[2].Tooltip = "Space GUID: " + row.SpaceGUID
		}
		if cells[1].Text == "" {
			cells[1].Text = "Unknown"
		}
		if cells[2].Text == "" {
			cells[2].Text = "Unknown"
		}
		if b := row.Budget; b != nil {
			for i, amount := range []string{b.Usage.Used, b.Usage.Remaining, b.Limit.Amount} {
				value, _ := new(big.Rat).SetString(amount)
				cells[i+3] = usageCell{Text: amount, numeric: value}
			}
			cells[6] = usagePercent(cells[3].numeric, cells[5].numeric)
			cells[7].Text = "No reset"
			if b.Window.End != nil {
				end := time.UnixMilli(*b.Window.End).UTC()
				cells[7] = usageCell{Text: usageRemaining(end.Sub(now)), Tooltip: end.Format("02 Jan 2006, 15:04:05 UTC"),
					Datetime: end.Format(time.RFC3339Nano), numeric: new(big.Rat).SetInt64(*b.Window.End)}
			}
		}
		matches := true
		for i, col := range table.Columns {
			if !strings.Contains(strings.ToLower(cells[i].Text), strings.ToLower(col.Filter)) {
				matches = false
				break
			}
		}
		if matches {
			table.Rows = append(table.Rows, cells)
		}
	}
	sort.Slice(table.Rows, func(i, j int) bool {
		a, b := table.Rows[i][sortIndex], table.Rows[j][sortIndex]
		cmp := strings.Compare(strings.ToLower(a.Text), strings.ToLower(b.Text))
		if active.Numeric || active.Key == "window" {
			if (a.numeric == nil) != (b.numeric == nil) {
				return a.numeric != nil // Missing amounts and undated windows go last in either direction.
			}
			if a.numeric != nil {
				cmp = a.numeric.Cmp(b.numeric)
			}
		}
		if cmp == 0 {
			return table.Rows[i][0].Detail < table.Rows[j][0].Detail
		}
		return (cmp < 0) != descending
	})
	return table
}

func writeUsageCSV(w http.ResponseWriter, table usageTable) {
	var data bytes.Buffer
	writer := csv.NewWriter(&data)
	record := make([]string, len(table.Columns))
	for i, col := range table.Columns {
		record[i] = col.Label
		if col.Key == "window" {
			record[i] = "Window ends (UTC)"
		}
	}
	_ = writer.Write(record) // bytes.Buffer does not return write errors.
	for _, row := range table.Rows {
		for i, cell := range row {
			value := cell.Text
			if cell.Datetime != "" {
				value = cell.Datetime
			}
			// Neutralize spreadsheet formulas in names and other untrusted text.
			if trimmed := strings.TrimSpace(value); trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
				value = "'" + value
			}
			record[i] = value
		}
		_ = writer.Write(record)
	}
	writer.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="inference-usage.csv"`)
	_, _ = w.Write(data.Bytes())
}

func usageRemaining(remaining time.Duration) string {
	switch {
	case remaining <= 0:
		return "Window ended"
	case remaining < time.Minute:
		return "Less than a minute"
	}
	unit, label := time.Minute, "minute"
	if remaining >= 24*time.Hour {
		unit, label = 24*time.Hour, "day"
	} else if remaining >= time.Hour {
		unit, label = time.Hour, "hour"
	}
	count := remaining / unit
	if count != 1 {
		label += "s"
	}
	return fmt.Sprintf("%d %s remaining", count, label)
}

const usagePageSize = 25

func (t *usageTable) paginate(requested string) {
	t.Filtered = len(t.Rows)
	if t.Filtered == 0 {
		return
	}
	t.Pages = (t.Filtered-1)/usagePageSize + 1
	page, err := strconv.Atoi(requested)
	if err != nil {
		page = 1
	}
	t.Page = min(max(page, 1), t.Pages)
	start := (t.Page - 1) * usagePageSize
	t.First, t.Last = start+1, min(start+usagePageSize, t.Filtered)
	t.Rows = t.Rows[start:t.Last]
	if t.Pages == 1 {
		return
	}
	query := t.query()
	if t.Page > 1 {
		query.Set("page", strconv.Itoa(t.Page-1))
		t.Previous = "/?" + query.Encode()
	}
	if t.Page < t.Pages {
		query.Set("page", strconv.Itoa(t.Page+1))
		t.Next = "/?" + query.Encode()
	}
}

func (t usageTable) query() url.Values {
	values := url.Values{"sort": {t.Sort}}
	for _, col := range t.Columns {
		if col.Filter != "" {
			values.Set("filter_"+col.Key, col.Filter)
		}
	}
	return values
}

func usagePercent(used, limit *big.Rat) usageCell {
	if used == nil || limit == nil || used.Sign() < 0 || limit.Sign() <= 0 {
		return usageCell{}
	}
	percent := new(big.Rat).Quo(used, limit)
	percent.Mul(percent, big.NewRat(100, 1))
	label := percent.FloatString(4)
	label = strings.TrimRight(strings.TrimRight(label, "0"), ".")
	if label == "0" && percent.Sign() > 0 {
		label = "<0.0001"
	}
	cell := usageCell{Text: label + "%", Meter: percent.FloatString(6), Tone: "low", numeric: percent}
	switch {
	case percent.Cmp(big.NewRat(100, 1)) >= 0:
		cell.Meter, cell.Tone = "100", "full"
	case percent.Cmp(big.NewRat(80, 1)) >= 0:
		cell.Tone = "near"
	case percent.Cmp(big.NewRat(50, 1)) >= 0:
		cell.Tone = "medium"
	}
	return cell
}

func renderUsage(w http.ResponseWriter, status int, page usagePage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = usagePageTemplate.Execute(w, page)
}
