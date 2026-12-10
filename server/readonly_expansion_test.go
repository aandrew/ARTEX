package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/traffic"
)

// TestReadOnlyAdversarialNonGETAndClosedRoutes asserts that:
//  1. Server.handle panics on any non-GET route registered as perm.ReadOnly.
//  2. Every non-GET route outside perm.Public/perm.Authenticated is denied (403)
//     for a read-only caller.
//  3. Every route explicitly left closed by the owner (Decision 2 + unapproved
//     Phase 3 routes) still returns 403 for a read-only caller.
func TestReadOnlyAdversarialNonGETAndClosedRoutes(t *testing.T) {
	s, h, _, roTok := newBareRoleServer(t)

	// 1. Server.handle must keep panicking on non-GET perm.ReadOnly.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Server.handle(%s, perm.ReadOnly) did not panic", method)
				}
			}()
			mux := newAPIMux()
			s.handle(mux, method+" /api/test-readonly-guard", perm.ReadOnly, func(http.ResponseWriter, *http.Request) {})
		}()
	}

	// 2. Adversarial sweep: zero non-GET perm.ReadOnly routes, and every non-GET
	// route outside perm.Public / perm.Authenticated returns 403 for read-only.
	nonGETChecked := 0
	for pattern, p := range s.apiRoutes().perms {
		if strings.HasPrefix(pattern, "GET ") {
			continue
		}
		if p == perm.ReadOnly {
			t.Errorf("non-GET route %s registered as perm.ReadOnly", pattern)
			continue
		}
		if p == perm.Public || p == perm.Authenticated {
			continue
		}
		method, path := materializeRoutePattern(pattern)
		w := doAuthedJSON(t, h, method, path, roTok, `{}`)
		assertAdminForbidden(t, fmt.Sprintf("[adversarial non-GET] %s", pattern), w)
		nonGETChecked++
	}
	if nonGETChecked < 150 {
		t.Fatalf("expected >=150 non-GET admin routes checked, got %d", nonGETChecked)
	}

	// 3. Every route left closed in Decision 2 plus the 5 unapproved Phase 3 routes
	// MUST return 403 for read-only.
	closedGETs := []string{
		// Workspace
		"/api/workspace/list",
		"/api/workspace/read",
		"/api/workspace/download",
		// Shared browser
		"/api/browser/status",
		"/api/browser/stream",
		// Raw traffic viewers & HAR
		"/api/traffic/exchange",
		"/api/traffic/blob",
		"/api/traffic/stream",
		"/api/traffic/export/har",
		// Tamper hooks & rewrite rules
		"/api/traffic/hooks",
		"/api/traffic/hooks/1/versions",
		"/api/traffic/rewrite-rules",
		// Logs
		"/api/logs",
		"/api/logs/history",
		"/api/logs/stream",
		// Chat bridges & task credentials
		"/api/chat-bridges",
		"/api/tasks/1/credentials",
		// Raw skill files
		"/api/skills/demo/files/SKILL.md",
		// Commands, audit, raw LLM record
		"/api/commands",
		"/api/audit",
		"/api/llm/records/1",
		// Four side-questions routes
		"/api/conversations/1/side-questions",
		"/api/tasks/1/chat/side-questions",
		"/api/tasks/1/intents/1/side-questions",
		"/api/side-questions/req-1/events",
		// Intercept detail (full audit)
		"/api/intercept/history/1",
		// Finding binding detail/body
		"/api/exploration/findings/1/traffic/1",
		"/api/exploration/findings/1/traffic/1/body",
		// ScopeSentry
		"/api/sync/scopesentry/status",
		"/api/sync/scopesentry/projects",
		"/api/sync/scopesentry/tasks",
		// Unapproved Phase 3 routes
		"/api/target-gate/exemptions",
		"/api/tasks/1/target-pins",
		"/api/conversations/1/target-pins",
		"/api/notify/channels",
		"/api/notify/deliveries",
	}
	for _, path := range closedGETs {
		w := doAuthedJSON(t, h, "GET", path, roTok, "")
		assertAdminForbidden(t, "[closed GET] GET "+path, w)
	}
}

func TestReadOnlyPhase0AssetRedactionHelper(t *testing.T) {
	orig := []*db.Asset{
		{
			ID:  10,
			URL: "https://app.example/login",
			Auth: []map[string]any{
				{"type": "basic", "username": "alice", "password": "s3cr3t-password", "token": "tok-xyz"},
			},
			Params: []map[string]any{
				{"location": "query", "name": "page", "value": "2", "type": "int"},
				{"location": "query", "name": "api_key", "value": "ak_live_999", "type": "string"},
				{"location": "header", "name": "Authorization", "value": "Bearer eyJabc.def.ghi"},
				{"location": "cookie", "name": "prefs", "value": "sid=secret-cookie"},
				{"location": "body", "name": "password", "value": "hunter2"},
				{"location": "query", "name": "sort", "value": "asc"},
			},
		},
	}

	redacted := redactAssetsForReadOnly(orig)
	if len(redacted) != 1 {
		t.Fatalf("len=%d want 1", len(redacted))
	}
	if redacted[0].Auth != nil {
		t.Fatalf("expected Auth nil for readonly, got %+v", redacted[0].Auth)
	}
	// Original must remain untouched (admin path byte-identical).
	if len(orig[0].Auth) != 1 || orig[0].Auth[0]["password"] != "s3cr3t-password" {
		t.Fatalf("orig Auth mutated: %+v", orig[0].Auth)
	}
	if orig[0].Params[1]["value"] != "ak_live_999" {
		t.Fatalf("orig Params mutated: %+v", orig[0].Params[1])
	}

	byName := map[string]map[string]any{}
	for _, p := range redacted[0].Params {
		byName[p["name"].(string)] = p
	}
	if byName["page"]["value"] != "2" || byName["sort"]["value"] != "asc" {
		t.Fatalf("benign param values stripped: %+v", redacted[0].Params)
	}
	for _, sensitive := range []string{"api_key", "Authorization", "prefs", "password"} {
		if _, hasVal := byName[sensitive]["value"]; hasVal {
			t.Errorf("sensitive param %q leaked value: %+v", sensitive, byName[sensitive])
		}
	}
}

func TestReadOnlyGetLLMOmitsBaseURL(t *testing.T) {
	s, h, adminTok, roTok := newBareRoleServer(t)
	s.llmOn = true
	s.llmCfg = agent.ConfigFrom("openai", "gpt-test", "https://internal-gw.corp.local/v1", "sk-secret", "http://user:pass@proxy.corp:8080")

	wAdmin := doAuthedJSON(t, h, "GET", "/api/llm", adminTok, "")
	if wAdmin.Code != http.StatusOK {
		t.Fatalf("admin GET /api/llm: %d %s", wAdmin.Code, wAdmin.Body.String())
	}
	var adminBody map[string]any
	if err := json.Unmarshal(wAdmin.Body.Bytes(), &adminBody); err != nil {
		t.Fatal(err)
	}
	if adminBody["base_url"] != "https://internal-gw.corp.local/v1" {
		t.Fatalf("admin base_url = %v, want full URL", adminBody["base_url"])
	}

	wRO := doAuthedJSON(t, h, "GET", "/api/llm", roTok, "")
	if wRO.Code != http.StatusOK {
		t.Fatalf("readonly GET /api/llm: %d %s", wRO.Code, wRO.Body.String())
	}
	var roBody map[string]any
	if err := json.Unmarshal(wRO.Body.Bytes(), &roBody); err != nil {
		t.Fatal(err)
	}
	if _, has := roBody["base_url"]; has {
		t.Fatalf("readonly GET /api/llm leaked base_url: %s", wRO.Body.String())
	}
	if roBody["model"] != "gpt-test" || roBody["configured"] != true {
		t.Fatalf("readonly GET /api/llm lost expected fields: %s", wRO.Body.String())
	}
}

func TestReadOnlySkillsGETDoesNotMkdirAll(t *testing.T) {
	s, h, _, roTok := newBareRoleServer(t)
	missingDir := filepath.Join(t.TempDir(), "skills-does-not-exist-yet")
	s.skillDir = missingDir
	s.m = &Manager{}

	w := doAuthedJSON(t, h, "GET", "/api/skills", roTok, "")
	if w.Code != http.StatusOK {
		t.Fatalf("readonly GET /api/skills: status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Skills []any `json:"skills"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Skills) != 0 {
		t.Fatalf("expected empty skills list, got %v", body.Skills)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("GET /api/skills created %s (err=%v); must not MkdirAll on GET", missingDir, err)
	}
}

func TestReadOnlyLLMRecordsAndTasksNilPG(t *testing.T) {
	s, h, _, roTok := newBareRoleServer(t)
	s.m = &Manager{} // pg is nil

	for _, path := range []string{"/api/llm/records", "/api/llm/records/tasks"} {
		w := doAuthedJSON(t, h, "GET", path, roTok, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s with nil PG: status=%d body=%s", path, w.Code, w.Body.String())
		}
	}
}

func TestReadOnlyInterceptReasonSanitizer(t *testing.T) {
	p := db.InterceptPending{
		ToolName:  "Bash",
		ToolInput: json.RawMessage(`{"command":"curl -H 'Authorization: Bearer super-secret' https://internal.corp/api"}`),
		Reason:    "[model] Blocked dangerous command: curl -H 'Authorization: Bearer super-secret' https://internal.corp/api via `cat /etc/shadow`",
	}
	redactInterceptPending(&p)
	if p.ToolInput != nil {
		t.Fatalf("ToolInput not cleared: %s", string(p.ToolInput))
	}
	if strings.Contains(p.Reason, "super-secret") || strings.Contains(p.Reason, "internal.corp") || strings.Contains(p.Reason, "/etc/shadow") {
		t.Fatalf("Reason leaked raw command echo: %q", p.Reason)
	}

	safe := db.InterceptPending{
		ToolName:  "Bash",
		ToolInput: json.RawMessage(`{"command":"rm -rf /tmp/foo"}`),
		Reason:    "intercept rule [block rm] requires user approval, please wait",
	}
	redactInterceptPending(&safe)
	if safe.Reason != "intercept rule [block rm] requires user approval, please wait" {
		t.Fatalf("safe rule reason mangled: %q", safe.Reason)
	}
}

func TestReadOnlyTrafficUnredactedDecision6(t *testing.T) {
	s, h, adminTok, roTok := newBareRoleServer(t)
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	s.m = &Manager{traffic: tr}

	const wantURL = "https://target.example/search?api_key=keep-query-123&mode=full"
	const needle = "unique-needle-body-token-9876"
	ingestBody := fmt.Sprintf(`{"exchanges":[{"method":"GET","url":%q,"status":200,"requestHeaders":{"User-Agent":"artex-test"},"responseHeaders":{"Content-Type":"text/plain"},"responseBody":%q}]}`, wantURL, "response contains "+needle)
	wIngest := doAuthedJSON(t, h, "POST", "/api/traffic/ingest", adminTok, ingestBody)
	if wIngest.Code != http.StatusOK {
		t.Fatalf("ingest traffic: %d %s", wIngest.Code, wIngest.Body.String())
	}

	// Decision 6: GET /api/traffic opens with NOTHING stripped — query strings
	// remain in exchanges[].url, proxy is kept, and ?q= search succeeds.
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"readonly", roTok},
		{"admin", adminTok},
	} {
		w := doAuthedJSON(t, h, "GET", "/api/traffic?q="+needle, tc.tok, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s GET /api/traffic?q=...: status=%d body=%s", tc.name, w.Code, w.Body.String())
		}
		var body struct {
			Proxy     string `json:"proxy"`
			Total     int    `json:"total"`
			Exchanges []struct {
				URL string `json:"url"`
			} `json:"exchanges"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s unmarshal traffic: %v", tc.name, err)
		}
		if body.Total != 1 || len(body.Exchanges) != 1 {
			t.Fatalf("%s GET /api/traffic?q=... total=%d len=%d, want 1", tc.name, body.Total, len(body.Exchanges))
		}
		if body.Exchanges[0].URL != wantURL {
			t.Errorf("%s traffic URL = %q, want %q (query string must not be stripped)", tc.name, body.Exchanges[0].URL, wantURL)
		}
		var raw map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if _, hasProxy := raw["proxy"]; !hasProxy {
			t.Errorf("%s GET /api/traffic omitted proxy key", tc.name)
		}
	}
}

func TestReadOnlyExpansionRoleSplitPG(t *testing.T) {
	s, h, task, findingID, adminTok, roTok := newRBACPGTestServer(t)
	pg := s.m.pg

	t.Run("Phase0_AssetsRedaction", func(t *testing.T) {
		tag := fmt.Sprintf("ro1-asset-%d.example", time.Now().UnixNano())
		var assetID int64
		err := pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, auth, params, last_seen)
			VALUES ('endpoint', $1, $1, $2, ARRAY[$3::jsonb], ARRAY[$4::jsonb,$5::jsonb,$6::jsonb], now()) RETURNING id`,
			tag,
			"https://"+tag+"/api",
			`{"type":"bearer","username":"admin-acct","password":"pw-secret-42","token":"tok-secret-99"}`,
			`{"location":"query","name":"page","value":"1"}`,
			`{"location":"query","name":"token","value":"secret-qtok"}`,
			`{"location":"cookie","name":"sid","value":"cookie-val"}`,
		).Scan(&assetID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })

		path := fmt.Sprintf("/api/assets?type=endpoint&dsl=domain=%q", tag)
		wAdmin := doAuthedJSON(t, h, "GET", path, adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/assets: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		if !strings.Contains(wAdmin.Body.String(), "pw-secret-42") || !strings.Contains(wAdmin.Body.String(), "secret-qtok") || !strings.Contains(wAdmin.Body.String(), "cookie-val") {
			t.Fatalf("admin GET /api/assets missing expected auth/params: %s", wAdmin.Body.String())
		}

		wRO := doAuthedJSON(t, h, "GET", path, roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/assets: %d %s", wRO.Code, wRO.Body.String())
		}
		roStr := wRO.Body.String()
		for _, leaked := range []string{"admin-acct", "pw-secret-42", "tok-secret-99", "secret-qtok", "cookie-val"} {
			if strings.Contains(roStr, leaked) {
				t.Errorf("readonly GET /api/assets leaked %q in body: %s", leaked, roStr)
			}
		}
		var roResp struct {
			Assets []map[string]any `json:"assets"`
		}
		if err := json.Unmarshal(wRO.Body.Bytes(), &roResp); err != nil || len(roResp.Assets) != 1 {
			t.Fatalf("readonly GET /api/assets parse: err=%v body=%s", err, roStr)
		}
		if _, hasAuth := roResp.Assets[0]["auth"]; hasAuth {
			t.Errorf("readonly GET /api/assets still serialized auth key: %s", roStr)
		}
		if !strings.Contains(roStr, `"value":"1"`) {
			t.Errorf("readonly GET /api/assets stripped benign param value: %s", roStr)
		}
	})

	t.Run("Phase0_ActivityAndFrontierLimitClamp", func(t *testing.T) {
		// Bulk insert 505 activities and 505 open intent nodes in this task's exploration.
		tx, err := pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 505; i++ {
			if _, err := tx.Exec(`INSERT INTO activity(exploration_id, worker, kind, summary) VALUES ($1, 'worker-1', 'text', $2)`,
				task.ExpID, fmt.Sprintf("act-%d", i)); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
			if _, err := tx.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1, 'intent', '{"text":"x"}', 5, 'open', 'planner')`,
				task.ExpID); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}

		wAct := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/exploration/activity?task=%s&limit=9999", task.ID), roTok, "")
		if wAct.Code != http.StatusOK {
			t.Fatalf("activity clamp status=%d body=%s", wAct.Code, wAct.Body.String())
		}
		var actResp struct {
			Items []ActivityDTO `json:"items"`
		}
		if err := json.Unmarshal(wAct.Body.Bytes(), &actResp); err != nil {
			t.Fatal(err)
		}
		if len(actResp.Items) != 500 {
			t.Errorf("activity ?limit=9999 returned %d items, want 500", len(actResp.Items))
		}

		wFr := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/exploration/frontier?task=%s&limit=9999", task.ID), roTok, "")
		if wFr.Code != http.StatusOK {
			t.Fatalf("frontier clamp status=%d body=%s", wFr.Code, wFr.Body.String())
		}
		var frResp []TaskNodeDTO
		if err := json.Unmarshal(wFr.Body.Bytes(), &frResp); err != nil {
			t.Fatal(err)
		}
		if len(frResp) != 500 {
			t.Errorf("frontier ?limit=9999 returned %d items, want 500", len(frResp))
		}
	})

	t.Run("Phase0_TaskLLMResolutionDoesNotPopulateCache", func(t *testing.T) {
		profID, err := pg.SaveProfile(&db.LLMProfile{
			Name:    fmt.Sprintf("ro1-res-%d", time.Now().UnixNano()),
			Format:  "openai",
			Model:   "gpt-resolution-test",
			BaseURL: "https://api.openai.com/v1",
			APIKey:  "sk-resolution-test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profID) })
		task.setLLMState(&profID, &profID, []int64{profID}, 1, "", "")
		t.Cleanup(func() {
			task.setLLMState(nil, nil, nil, 2, "", "")
		})

		s.invalidateProfileAgents()
		w := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/tasks/%s/llm/resolution", task.ID), roTok, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET llm/resolution: %d %s", w.Code, w.Body.String())
		}
		var res map[string]taskLLMResolution
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if !res["worker"].Available {
			t.Fatalf("expected worker resolution available=true, got %+v", res["worker"])
		}
		s.provCacheMu.Lock()
		cached := s.provByProfile[profID] != nil
		s.provCacheMu.Unlock()
		if cached {
			t.Fatalf("GET /api/tasks/{id}/llm/resolution populated s.provByProfile[%d]", profID)
		}
	})

	t.Run("Phase1_ConversationsUnfilteredAndAllKindsDetail", func(t *testing.T) {
		title := fmt.Sprintf("adhoc-admin-chat-%d", time.Now().UnixNano())
		conv, err := pg.CreateConversation("mainagent", title, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.DeleteConversations([]int64{conv.ID}) })

		// Verify read-only sees ad-hoc conversations (Decision 5: no filtering).
		wList := doAuthedJSON(t, h, "GET", "/api/conversations", roTok, "")
		if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), title) {
			t.Fatalf("readonly GET /api/conversations missing ad-hoc conv %q: %d %s", title, wList.Code, wList.Body.String())
		}

		// Append all 6 activity kinds and verify read-only gets full detail on every kind (Decision 3).
		seqs := map[string]int64{}
		for _, kind := range []string{"text", "result", "tool_use", "tool_result", "thinking", "user"} {
			seq, err := pg.AppendConvActivity(conv.ID, db.Activity{
				Worker:  "mainagent",
				Kind:    kind,
				Tool:    "bash",
				Summary: "conv-summary-" + kind,
				Detail:  "conv-full-detail-" + kind,
			})
			if err != nil {
				t.Fatal(err)
			}
			seqs[kind] = seq
		}

		wMsgs := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/conversations/%d/messages", conv.ID), roTok, "")
		if wMsgs.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/conversations/%d/messages: %d %s", conv.ID, wMsgs.Code, wMsgs.Body.String())
		}
		for kind, seq := range seqs {
			wDet := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/conversations/%d/messages/%d", conv.ID, seq), roTok, "")
			if wDet.Code != http.StatusOK {
				t.Fatalf("readonly conv message detail kind=%s: %d %s", kind, wDet.Code, wDet.Body.String())
			}
			var body struct {
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal(wDet.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			want := "conv-full-detail-" + kind
			if body.Detail != want {
				t.Errorf("readonly conv message detail kind=%s: got %q want %q", kind, body.Detail, want)
			}
		}
	})

	t.Run("TierB_FindingsExport", func(t *testing.T) {
		// Seed a traffic binding on findingID with sensitive ReqHead/RespHead.
		tr, err := traffic.Open(filepath.Join(s.m.dir, "traffic"), ":0")
		if err != nil {
			t.Fatal(err)
		}
		prevTraffic := s.m.traffic
		s.m.traffic = tr
		t.Cleanup(func() {
			s.m.traffic = prevTraffic
			tr.Close()
		})
		seedServerEvidenceFlow(t, s, "ro1-export-flow", []byte("raw-export-body-bytes"))
		bound, err := s.evidenceStore().Bind(context.Background(), findingID, []db.TrafficRef{{TrafficID: "ro1-export-flow", Role: "proof", Note: "export note"}})
		if err != nil {
			t.Fatal(err)
		}
		bindingID := bound.Bindings[0].ID

		// Non-admin format=md-zip MUST be rejected with 403.
		wROZip := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-zip", findingID), roTok, "")
		assertAdminForbidden(t, "readonly findings export md-zip", wROZip)

		// Admin format=md-zip MUST still return a valid ZIP with raw evidence.
		wAdminZip := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-zip", findingID), adminTok, "")
		if wAdminZip.Code != http.StatusOK {
			t.Fatalf("admin md-zip export: %d %s", wAdminZip.Code, wAdminZip.Body.String())
		}
		zr, err := zip.NewReader(bytes.NewReader(wAdminZip.Body.Bytes()), int64(wAdminZip.Body.Len()))
		if err != nil || len(zr.File) < 2 {
			t.Fatalf("admin md-zip invalid: err=%v files=%d", err, len(zr.File))
		}

		// Corrupt the blob on disk so StageFindingsExport(copyBodies=true) would fail,
		// proving non-md-zip formats do NOT run StageFindingsExport blob staging.
		snap := bound.Bindings[0].Snapshot
		blobPath := filepath.Join(s.m.dir, "evidence", "blobs", snap.RespHash[:2], snap.RespHash+".bin")
		if err := os.WriteFile(blobPath, []byte("corrupted-for-test"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{"csv", "json", "md-single"} {
			path := fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=%s", findingID, format)
			wRO := doAuthedJSON(t, h, "GET", path, roTok, "")
			if wRO.Code != http.StatusOK {
				t.Fatalf("readonly export format=%s: status=%d body=%s", format, wRO.Code, wRO.Body.String())
			}
			if !strings.Contains(wRO.Body.String(), fmt.Sprint(bindingID)) {
				t.Errorf("readonly export format=%s missing binding ID %d", format, bindingID)
			}
			if strings.Contains(wRO.Body.String(), "req_head") || strings.Contains(wRO.Body.String(), "resp_head") {
				t.Errorf("readonly export format=%s leaked req_head/resp_head", format)
			}
		}
	})

	t.Run("TierB_LLMProfiles", func(t *testing.T) {
		profID, err := pg.SaveProfile(&db.LLMProfile{
			Name:             fmt.Sprintf("ro1-prof-%d", time.Now().UnixNano()),
			Format:           "openai",
			Model:            "gpt-4.1-mini",
			BaseURL:          "https://secret-gw.internal/v1",
			Proxy:            "http://u:p@proxy.internal:8080",
			APIKey:           "sk-proj-secret-9876",
			SessionHeaderKey: "X-Internal-Session",
			UserAgent:        "Custom-Internal-UA/1.0",
			PriceInputPerM:   1.25,
			Streaming:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profID) })
		wantID := strconv.FormatInt(profID, 10)

		findProf := func(body []byte) map[string]any {
			var resp struct {
				Profiles []map[string]any `json:"profiles"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatal(err)
			}
			for _, p := range resp.Profiles {
				if p["id"] == wantID {
					return p
				}
			}
			t.Fatalf("profile %s not found in %s", wantID, string(body))
			return nil
		}

		wAdmin := doAuthedJSON(t, h, "GET", "/api/llm/profiles", adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/llm/profiles: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		adminProf := findProf(wAdmin.Body.Bytes())
		if adminProf["api_key_hint"] == "" || adminProf["base_url"] != "https://secret-gw.internal/v1" || adminProf["proxy"] == "" || adminProf["session_header_key"] != "X-Internal-Session" || adminProf["user_agent"] != "Custom-Internal-UA/1.0" {
			t.Fatalf("admin profile missing expected fields: %+v", adminProf)
		}

		wRO := doAuthedJSON(t, h, "GET", "/api/llm/profiles", roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/llm/profiles: %d %s", wRO.Code, wRO.Body.String())
		}
		roProf := findProf(wRO.Body.Bytes())
		for _, secretKey := range []string{"api_key_hint", "base_url", "proxy", "session_header_key", "user_agent"} {
			if _, exists := roProf[secretKey]; exists {
				t.Errorf("readonly GET /api/llm/profiles leaked %q: %+v", secretKey, roProf)
			}
		}
		if roProf["model"] != "gpt-4.1-mini" || roProf["price_input_per_m"] != 1.25 || roProf["proxy_set"] != true {
			t.Errorf("readonly GET /api/llm/profiles missing metadata: %+v", roProf)
		}
	})

	t.Run("TierB_LLMPool", func(t *testing.T) {
		profID, err := pg.SaveProfile(&db.LLMProfile{
			Name:   fmt.Sprintf("ro1-pool-%d", time.Now().UnixNano()),
			Format: "openai",
			Model:  "gpt-pool",
			APIKey: "sk-pool-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			s.llmHealth.Reset(profID)
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profID)
		})
		const upstreamErr = "POST https://secret-gateway.internal/v1/chat: 502 upstream leaked token=xyz"
		s.llmHealth.Trip(profID, upstreamErr, false)
		wantID := strconv.FormatInt(profID, 10)

		findMember := func(body []byte) map[string]any {
			var resp struct {
				Chain []map[string]any `json:"chain"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatal(err)
			}
			for _, m := range resp.Chain {
				if m["profile_id"] == wantID {
					return m
				}
			}
			t.Fatalf("pool member %s not found in %s", wantID, string(body))
			return nil
		}

		wAdmin := doAuthedJSON(t, h, "GET", "/api/llm/pool", adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/llm/pool: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		adminM := findMember(wAdmin.Body.Bytes())
		if adminM["last_error"] != upstreamErr {
			t.Fatalf("admin pool last_error = %v, want %q", adminM["last_error"], upstreamErr)
		}

		wRO := doAuthedJSON(t, h, "GET", "/api/llm/pool", roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/llm/pool: %d %s", wRO.Code, wRO.Body.String())
		}
		roM := findMember(wRO.Body.Bytes())
		if _, hasErr := roM["last_error"]; hasErr {
			t.Errorf("readonly GET /api/llm/pool leaked last_error: %+v", roM)
		}
		if roM["fails"].(float64) < 1 {
			t.Errorf("readonly GET /api/llm/pool lost fails counter: %+v", roM)
		}
	})

	t.Run("TierB_LLMRecords", func(t *testing.T) {
		recTask := fmt.Sprintf("ro1-llmrec-%d", time.Now().UnixNano())
		t.Cleanup(func() { _, _ = pg.DeleteLLMRecords(recTask) })
		const rawErr = "upstream 500 from https://internal-gw/v1: bearer secret"
		for i := 0; i < 205; i++ {
			if err := pg.InsertLLMRecord(&db.LLMRecord{
				Model:     "gpt-rec",
				SessionID: "sess-1",
				TaskID:    recTask,
				Status:    "error",
				Error:     rawErr,
			}); err != nil {
				t.Fatal(err)
			}
		}

		path := "/api/llm/records?size=9999&task=" + recTask
		wAdmin := doAuthedJSON(t, h, "GET", path, adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/llm/records: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		var adminResp struct {
			Records []db.LLMRecord `json:"records"`
			Total   int            `json:"total"`
		}
		if err := json.Unmarshal(wAdmin.Body.Bytes(), &adminResp); err != nil {
			t.Fatal(err)
		}
		if len(adminResp.Records) != 200 || adminResp.Total != 205 {
			t.Fatalf("admin size cap: len=%d total=%d, want 200/205", len(adminResp.Records), adminResp.Total)
		}
		if adminResp.Records[0].Error != rawErr {
			t.Fatalf("admin llm record missing error: %+v", adminResp.Records[0])
		}

		wRO := doAuthedJSON(t, h, "GET", path, roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/llm/records: %d %s", wRO.Code, wRO.Body.String())
		}
		if strings.Contains(wRO.Body.String(), rawErr) {
			t.Fatalf("readonly GET /api/llm/records leaked raw error")
		}
		var roResp struct {
			Records []map[string]any `json:"records"`
			Total   int              `json:"total"`
		}
		if err := json.Unmarshal(wRO.Body.Bytes(), &roResp); err != nil {
			t.Fatal(err)
		}
		if len(roResp.Records) != 200 {
			t.Errorf("readonly ?size=9999 returned %d records, want 200", len(roResp.Records))
		}
		if _, hasErr := roResp.Records[0]["error"]; hasErr {
			t.Errorf("readonly llm record still serialized error key: %+v", roResp.Records[0])
		}
	})

	t.Run("TierB_MCP", func(t *testing.T) {
		mcpName := fmt.Sprintf("ro1-mcp-%d", time.Now().UnixNano())
		mcpID, err := pg.SaveMCP(&db.MCPServer{
			Name:           mcpName,
			Transport:      "stdio",
			Command:        "/usr/local/bin/secret-mcp",
			Args:           json.RawMessage(`["--token","cli-arg-secret"]`),
			Env:            json.RawMessage(`{"SECRET_KEY":"env-val"}`),
			URL:            "https://user:pass@mcp.internal/sse?key=123",
			Enabled:        true,
			TimeoutSeconds: 60,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(mcpID) })
		if err := pg.UpdateMCPHealth(mcpID, false, "dial https://mcp.internal failed: 401"); err != nil {
			t.Fatal(err)
		}
		if err := pg.SaveMCPTools(mcpID, []db.MCPTool{{Name: "scan_host", Description: "scans"}}); err != nil {
			t.Fatal(err)
		}

		findMCP := func(body []byte) map[string]any {
			var resp struct {
				Servers []map[string]any `json:"servers"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatal(err)
			}
			for _, m := range resp.Servers {
				if m["name"] == mcpName {
					return m
				}
			}
			t.Fatalf("mcp %q not found in %s", mcpName, string(body))
			return nil
		}

		wAdmin := doAuthedJSON(t, h, "GET", "/api/mcp", adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/mcp: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		adminM := findMCP(wAdmin.Body.Bytes())
		if adminM["command"] != "/usr/local/bin/secret-mcp" || adminM["url"] != "https://user:pass@mcp.internal/sse?key=123" || adminM["last_connect_err"] == nil {
			t.Fatalf("admin GET /api/mcp missing full fields: %+v", adminM)
		}

		wRO := doAuthedJSON(t, h, "GET", "/api/mcp", roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/mcp: %d %s", wRO.Code, wRO.Body.String())
		}
		roM := findMCP(wRO.Body.Bytes())
		for _, secretKey := range []string{"command", "args", "env", "url", "last_connect_err"} {
			if _, exists := roM[secretKey]; exists {
				t.Errorf("readonly GET /api/mcp leaked %q: %+v", secretKey, roM)
			}
		}
		if roM["transport"] != "stdio" || roM["enabled"] != true || roM["tools"] == nil {
			t.Errorf("readonly GET /api/mcp missing summary metadata: %+v", roM)
		}
	})

	t.Run("TierB_Tools", func(t *testing.T) {
		toolKey := fmt.Sprintf("ro1_custom_%d", time.Now().UnixNano())
		_, err := pg.Exec(`INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
			VALUES ($1, false, 'custom scanner', '{}', '["worker"]', true, 'command', $2, false)`,
			toolKey, `{"command":"curl -H 'X-Api-Key: raw' https://internal.tool/run","url":"https://secret.tool/?k=1"}`)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })

		findTool := func(body []byte) map[string]any {
			var resp struct {
				Tools []map[string]any `json:"tools"`
			}
			if err := json.Unmarshal(body, &resp); err != nil {
				t.Fatal(err)
			}
			for _, item := range resp.Tools {
				if item["key"] == toolKey {
					return item
				}
			}
			t.Fatalf("tool %q not found in %s", toolKey, string(body))
			return nil
		}

		wAdmin := doAuthedJSON(t, h, "GET", "/api/tools", adminTok, "")
		if wAdmin.Code != http.StatusOK {
			t.Fatalf("admin GET /api/tools: %d %s", wAdmin.Code, wAdmin.Body.String())
		}
		adminTool := findTool(wAdmin.Body.Bytes())
		if adminTool["exec"] == nil {
			t.Fatalf("admin GET /api/tools missing exec: %+v", adminTool)
		}

		wRO := doAuthedJSON(t, h, "GET", "/api/tools", roTok, "")
		if wRO.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/tools: %d %s", wRO.Code, wRO.Body.String())
		}
		roTool := findTool(wRO.Body.Bytes())
		if _, hasExec := roTool["exec"]; hasExec {
			t.Errorf("readonly GET /api/tools leaked exec key: %+v", roTool)
		}
		if roTool["description"] != "custom scanner" || roTool["kind"] != "command" {
			t.Errorf("readonly GET /api/tools missing catalog metadata: %+v", roTool)
		}
	})

	t.Run("TierB_InterceptRoutes", func(t *testing.T) {
		scope := fmt.Sprintf("ro1-intercept-%d", time.Now().UnixNano())
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })

		rawCmd := "curl -H 'Authorization: Bearer secret-tok-77' https://secret.internal/admin"
		rawInput, _ := json.Marshal(map[string]string{"command": rawCmd})
		rawReason := "[model] Blocked command: " + rawCmd + " and `cat /etc/shadow`"

		pendingID, err := pg.CreateInterceptPending(0, 0, scope, "worker-1", "Bash", rawInput, rawReason)
		if err != nil {
			t.Fatal(err)
		}
		decidedID, err := pg.CreateDecidedIntercept(0, 0, scope, "worker-1", "Bash", rawInput, "denied", rawReason)
		if err != nil {
			t.Fatal(err)
		}
		// Seed 205 additional task rows to verify ListTaskIntercepts 200-row cap.
		for i := 0; i < 205; i++ {
			if _, err := pg.CreateDecidedIntercept(0, 0, scope, "worker-1", "Bash", []byte(`{"command":"echo ok"}`), "allowed", "ok"); err != nil {
				t.Fatal(err)
			}
		}

		// 1. GET /api/intercept/pending
		wAdminList := doAuthedJSON(t, h, "GET", "/api/intercept/pending", adminTok, "")
		if wAdminList.Code != http.StatusOK || !strings.Contains(wAdminList.Body.String(), "secret-tok-77") {
			t.Fatalf("admin GET /api/intercept/pending: %d %s", wAdminList.Code, wAdminList.Body.String())
		}
		wROList := doAuthedJSON(t, h, "GET", "/api/intercept/pending", roTok, "")
		if wROList.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/intercept/pending: %d %s", wROList.Code, wROList.Body.String())
		}
		if strings.Contains(wROList.Body.String(), "secret-tok-77") || strings.Contains(wROList.Body.String(), "/etc/shadow") {
			t.Errorf("readonly GET /api/intercept/pending leaked raw input/reason: %s", wROList.Body.String())
		}

		// 2. GET /api/intercept/pending/{id} — pending row role-split + decided row returns 404.
		wAdminOne := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/pending/%d", pendingID), adminTok, "")
		if wAdminOne.Code != http.StatusOK || !strings.Contains(wAdminOne.Body.String(), "secret-tok-77") {
			t.Fatalf("admin GET /api/intercept/pending/%d: %d %s", pendingID, wAdminOne.Code, wAdminOne.Body.String())
		}
		wROOne := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/pending/%d", pendingID), roTok, "")
		if wROOne.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/intercept/pending/%d: %d %s", pendingID, wROOne.Code, wROOne.Body.String())
		}
		if strings.Contains(wROOne.Body.String(), "secret-tok-77") || strings.Contains(wROOne.Body.String(), "/etc/shadow") {
			t.Errorf("readonly GET /api/intercept/pending/%d leaked input/reason: %s", pendingID, wROOne.Body.String())
		}
		var oneRO map[string]any
		if err := json.Unmarshal(wROOne.Body.Bytes(), &oneRO); err != nil {
			t.Fatal(err)
		}
		if oneRO["tool_input"] != nil {
			t.Errorf("readonly GET /api/intercept/pending/{id} tool_input = %v, want nil", oneRO["tool_input"])
		}
		if oneRO["risk"] == nil {
			t.Errorf("readonly GET /api/intercept/pending/{id} missing risk badge")
		}

		// Decided row MUST return 404 on GET /api/intercept/pending/{id} (WHERE id=$1 AND status='pending').
		for _, tok := range []string{adminTok, roTok} {
			wDec := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/pending/%d", decidedID), tok, "")
			if wDec.Code != http.StatusNotFound {
				t.Errorf("GET /api/intercept/pending/%d (decided) status=%d want 404; body=%s", decidedID, wDec.Code, wDec.Body.String())
			}
		}

		// 3. GET /api/intercept/history (paginated & unpaginated)
		wAdminHist := doAuthedJSON(t, h, "GET", "/api/intercept/history?page=1&size=50&status=denied", adminTok, "")
		if wAdminHist.Code != http.StatusOK || !strings.Contains(wAdminHist.Body.String(), "secret-tok-77") {
			t.Fatalf("admin GET /api/intercept/history: %d %s", wAdminHist.Code, wAdminHist.Body.String())
		}
		wROHist := doAuthedJSON(t, h, "GET", "/api/intercept/history?page=1&size=50&status=denied", roTok, "")
		if wROHist.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/intercept/history: %d %s", wROHist.Code, wROHist.Body.String())
		}
		if strings.Contains(wROHist.Body.String(), "secret-tok-77") || strings.Contains(wROHist.Body.String(), "/etc/shadow") {
			t.Errorf("readonly GET /api/intercept/history leaked raw input/reason")
		}

		// 4. GET /api/intercept/task/{taskID} (cap at 200 rows + role-split)
		wAdminTask := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/task/%s", scope), adminTok, "")
		if wAdminTask.Code != http.StatusOK {
			t.Fatalf("admin GET /api/intercept/task/%s: %d %s", scope, wAdminTask.Code, wAdminTask.Body.String())
		}
		var adminTaskResp struct {
			Items []db.InterceptApprovalRow `json:"items"`
			Total int                       `json:"total"`
		}
		if err := json.Unmarshal(wAdminTask.Body.Bytes(), &adminTaskResp); err != nil {
			t.Fatal(err)
		}
		if len(adminTaskResp.Items) != 200 || adminTaskResp.Total != 200 {
			t.Errorf("ListTaskIntercepts cap: len=%d total=%d, want 200/200", len(adminTaskResp.Items), adminTaskResp.Total)
		}

		wAdminTaskFilt := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/task/%s?page=1&size=20&status=denied", scope), adminTok, "")
		if wAdminTaskFilt.Code != http.StatusOK || !strings.Contains(wAdminTaskFilt.Body.String(), "secret-tok-77") {
			t.Fatalf("admin GET /api/intercept/task/%s?status=denied: %d %s", scope, wAdminTaskFilt.Code, wAdminTaskFilt.Body.String())
		}
		wROTaskFilt := doAuthedJSON(t, h, "GET", fmt.Sprintf("/api/intercept/task/%s?page=1&size=20&status=denied", scope), roTok, "")
		if wROTaskFilt.Code != http.StatusOK {
			t.Fatalf("readonly GET /api/intercept/task/%s?status=denied: %d %s", scope, wROTaskFilt.Code, wROTaskFilt.Body.String())
		}
		if strings.Contains(wROTaskFilt.Body.String(), "secret-tok-77") || strings.Contains(wROTaskFilt.Body.String(), "/etc/shadow") {
			t.Errorf("readonly GET /api/intercept/task/%s leaked raw input/reason", scope)
		}
	})
}
