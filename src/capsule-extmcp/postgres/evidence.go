package postgres

import (
	"cf-agentgateway-capsule/plugin"
	mcpconfig "cf-mcp-config"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
)

var evidenceID = regexp.MustCompile(`^[a-f0-9]{64}$`)

type evidenceCursor struct {
	Time time.Time
	ID   string
}

// ServeEvidence is exposed exclusively through the broker-only management
// route. The broker supplies the CF-authorized instance and space.
func (s *Store) ServeEvidence(w http.ResponseWriter, r *http.Request) {
	s.serveEvidence(w, r, nil)
}

func (s *Store) EvidenceHandler(producer *plugin.SignedProducer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.serveEvidence(w, r, producer) }
}

func (s *Store) serveEvidence(w http.ResponseWriter, r *http.Request, producer *plugin.SignedProducer) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	instance, space := q.Get("instance"), q.Get("space")
	if !mcpconfig.ValidID(instance) || !mcpconfig.ValidID(space) {
		http.Error(w, "Invalid evidence scope.", http.StatusBadRequest)
		return
	}
	var cursor evidenceCursor
	if value := q.Get("before"); value != "" {
		if len(value) > 256 {
			http.Error(w, "Invalid evidence cursor.", http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || json.Unmarshal(raw, &cursor) != nil || cursor.Time.IsZero() || !evidenceID.MatchString(cursor.ID) {
			http.Error(w, "Invalid evidence cursor.", http.StatusBadRequest)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if id := q.Get("record"); id != "" {
		if !evidenceID.MatchString(id) {
			http.Error(w, "Invalid capsule ID.", http.StatusBadRequest)
			return
		}
		if q.Get("view") == "encrypted" {
			c, err := s.Get(ctx, id)
			if err != nil || !inEvidenceScope(c, s.logID, instance, space) || c.Retention == nil || !c.Retention.ExpiresAt.After(time.Now()) {
				http.Error(w, "Capture unavailable.", http.StatusNotFound)
				return
			}
			var data []byte
			err = s.pool.QueryRow(ctx, `SELECT ciphertext FROM agw_capsule_originals WHERE log_id=$1 AND capsule_id=$2 AND expires_at>now()`, s.logID, id).Scan(&data)
			if err != nil || plugin.OriginalDigest(data) != c.Retention.CiphertextDigest {
				http.Error(w, "Capture unavailable.", http.StatusNotFound)
				return
			}
			var signed struct {
				ActionID string `json:"action_id"`
			}
			if json.Unmarshal(c.Bytes, &signed) != nil || signed.ActionID == "" {
				http.Error(w, "Capture unavailable.", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mcpconfig.EncryptedCapture{ID: c.ID, ActionID: signed.ActionID, Kind: c.Retention.Kind, Digest: c.Retention.CiphertextDigest, Ciphertext: data})
			return
		}
		if q.Get("view") == "preview" || q.Get("view") == "disclosure" {
			c, err := s.Get(ctx, id)
			if err != nil || !inEvidenceScope(c, s.logID, instance, space) {
				http.Error(w, "Capsule not found.", http.StatusNotFound)
				return
			}
			item := evidenceItem(c)
			w.Header().Set("Content-Type", "application/json")
			if q.Get("view") == "preview" {
				_ = json.NewEncoder(w).Encode(item)
				return
			}
			if producer == nil {
				http.Error(w, "Signing unavailable.", http.StatusServiceUnavailable)
				return
			}
			sealed, err := producer.SealDisclosure(rand.Text(), item.Disclose(q["include"]))
			if err != nil {
				http.Error(w, "Signing failed.", http.StatusServiceUnavailable)
				return
			}
			verified, err := emit.VerifyEnvelope(sealed.CapsuleID, sealed.Envelope)
			if err != nil || !verified.OK {
				http.Error(w, "Verification failed.", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(mcpconfig.EvidenceArtifact{Capsule: sealed.Payload, Envelope: sealed.Envelope, KeyID: hex.EncodeToString(verified.PublicKey)})
			return
		}
		s.serveEvidenceReport(ctx, w, instance, space, id)
		return
	}
	var before any
	if !cursor.Time.IsZero() {
		before = cursor.Time
	}
	const limit = 20
	rows, err := s.pool.Query(ctx, `SELECT capsule_id,observed_at FROM agw_capsules
WHERE log_id=$1 AND installation=$1 AND instance_id=$2 AND record->'Identity'->>'space_id'=$3
AND ($4::timestamptz IS NULL OR (observed_at,capsule_id)<($4,$5))
AND ($7='' OR record->>'Phase'=$7)
AND ($8='' OR strpos(lower(record->>'Tool'),lower($8))>0 OR EXISTS (
 SELECT 1 FROM jsonb_array_elements(record->'Inference'->'calls') AS c WHERE strpos(lower(c->>'name'),lower($8))>0))
ORDER BY observed_at DESC,capsule_id DESC LIMIT $6`, s.logID, instance, space, before, cursor.ID, limit+1, q.Get("phase"), q.Get("tool"))
	if err != nil {
		http.Error(w, "Evidence unavailable.", http.StatusServiceUnavailable)
		return
	}
	var ids []evidenceCursor
	for rows.Next() {
		var entry evidenceCursor
		if err := rows.Scan(&entry.ID, &entry.Time); err != nil {
			rows.Close()
			http.Error(w, "Evidence unavailable.", http.StatusServiceUnavailable)
			return
		}
		ids = append(ids, entry)
	}
	rows.Close()
	if rows.Err() != nil {
		http.Error(w, "Evidence unavailable.", http.StatusServiceUnavailable)
		return
	}
	page := mcpconfig.EvidencePage{Items: []mcpconfig.EvidenceItem{}}
	if len(ids) > limit {
		ids = ids[:limit]
		data, _ := json.Marshal(ids[limit-1])
		page.Next = base64.RawURLEncoding.EncodeToString(data)
	}
	for _, entry := range ids {
		c, err := s.Get(ctx, entry.ID)
		// Get verifies signed bytes and storage metadata. Recheck the authorized
		// scope from that signed record rather than trusting the SQL index alone.
		if err != nil || c.Identity.Instance != instance || c.Identity.Space != space || c.Identity.Installation != s.logID {
			http.Error(w, "Evidence unavailable.", http.StatusServiceUnavailable)
			return
		}
		page.Items = append(page.Items, evidenceItem(c))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func evidenceItem(c plugin.Capsule) mcpconfig.EvidenceItem {
	item := mcpconfig.EvidenceItem{ID: c.ID, ObservedAt: c.ObservedAt, Phase: c.Phase, Tool: c.Tool, Parent: c.Parent, Backends: c.Backends, Binding: c.Identity.Binding, AuthMethod: c.Identity.SelectedIdentity.AuthMethod}
	var payload struct {
		Model struct {
			Compute struct {
				Input  string `json:"agent_input_digest"`
				Output string `json:"agent_output_digest"`
			} `json:"compute_attestation"`
		} `json:"model_attestation"`
	}
	if json.Unmarshal(c.Bytes, &payload) == nil {
		item.InputDigest = payload.Model.Compute.Input
		item.OutputDigest = payload.Model.Compute.Output
	}
	if c.Inference != nil {
		item.Model, item.CallsTotal = c.Inference.Model, c.Inference.CallsTotal
		for _, call := range c.Inference.Calls {
			item.Calls = append(item.Calls, mcpconfig.EvidenceCall{ID: call.ID, Name: call.Name, ArgumentsDigest: call.ArgumentsDigest})
		}
	}
	if c.Retention != nil {
		item.OriginalKind = c.Retention.Kind
		item.OriginalExpiry = &c.Retention.ExpiresAt
	}
	if c.Proposal != nil {
		item.Proposal, item.CallID, item.Match = c.Proposal.CapsuleID, c.Proposal.CallID, c.Proposal.Match
	}
	return item
}

func (s *Store) serveEvidenceReport(ctx context.Context, w http.ResponseWriter, instance, space, root string) {
	// An outcome chains to an attempt, which can cite a proposal. Follow only
	// these relationships and never export an artifact from a different scope.
	var report mcpconfig.EvidenceReport
	queue := []string{root}
	seen := map[string]bool{}
	for len(queue) > 0 && len(seen) < 3 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		c, err := s.Get(ctx, id)
		if err != nil || !inEvidenceScope(c, s.logID, instance, space) {
			if id == root {
				http.Error(w, "Capsule not found.", http.StatusNotFound)
				return
			}
			continue
		}
		verified, err := emit.VerifyEnvelope(id, c.Envelope)
		if err != nil || !verified.OK {
			http.Error(w, "Evidence unavailable.", http.StatusServiceUnavailable)
			return
		}
		report.Records = append(report.Records, mcpconfig.EvidenceArtifact{Capsule: c.Bytes, Envelope: c.Envelope, KeyID: hex.EncodeToString(verified.PublicKey)})
		if c.Parent != "" {
			queue = append(queue, c.Parent)
		}
		if c.Proposal != nil {
			queue = append(queue, c.Proposal.CapsuleID)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func inEvidenceScope(c plugin.Capsule, installation, instance, space string) bool {
	return c.Identity.Installation == installation && c.Identity.Instance == instance && c.Identity.Space == space
}
