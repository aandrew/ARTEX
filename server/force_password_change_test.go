package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func decodeLoginResp(t *testing.T, w *httptest.ResponseRecorder) (token string, mustChange bool) {
	t.Helper()
	var out struct {
		Token              string `json:"token"`
		MustChangePassword *bool  `json:"must_change_password"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" || out.MustChangePassword == nil {
		t.Fatalf("unexpected login response body=%s (err=%v)", w.Body.String(), err)
	}
	return out.Token, *out.MustChangePassword
}

func decodeAuthMe(t *testing.T, w *httptest.ResponseRecorder) (id int64, username, role string, mustChange bool) {
	t.Helper()
	var out struct {
		ID                 int64  `json:"id"`
		Username           string `json:"username"`
		Role               string `json:"role"`
		MustChangePassword *bool  `json:"must_change_password"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.MustChangePassword == nil {
		t.Fatalf("unexpected /api/auth/me body=%s (err=%v)", w.Body.String(), err)
	}
	return out.ID, out.Username, out.Role, *out.MustChangePassword
}

func TestForcePasswordChangeFlowAndGate(t *testing.T) {
	s, h := newUsersAPITestServer(t)

	// 1. First-run /setup creates an admin with must_change_password = false (unaffected).
	s.setupMu.Lock()
	s.setupToken = "fpc-setup-1"
	s.setupMu.Unlock()
	w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"rootadmin","password":"rootadmin-pass-1","setup_token":"fpc-setup-1"}`)
	if w.Code != 200 {
		t.Fatalf("init rootadmin: %d %s", w.Code, w.Body.String())
	}
	adminTok := decodeToken(t, w)

	w = doAuthedJSON(t, h, "GET", "/api/auth/me", adminTok, "")
	if w.Code != 200 {
		t.Fatalf("GET /api/auth/me (unflagged admin): %d %s", w.Code, w.Body.String())
	}
	adminID, _, _, adminMustChange := decodeAuthMe(t, w)
	if adminMustChange {
		t.Fatalf("first-run /setup admin must_change_password = true, want false")
	}
	// Unflagged admin is not over-blocked on admin routes.
	if w := doAuthedJSON(t, h, "GET", "/api/users", adminTok, ""); w.Code != 200 {
		t.Fatalf("unflagged admin GET /api/users: status=%d want 200; body=%s", w.Code, w.Body.String())
	}

	// 2. POST /api/users creates an account with must_change_password = true,
	//    and GET /api/users exposes it (without password_hash).
	w = doAuthedJSON(t, h, "POST", "/api/users", adminTok,
		`{"username":"newadmin","password":"initial-pass-123","role":"admin"}`)
	if w.Code != 201 {
		t.Fatalf("create newadmin: %d %s", w.Code, w.Body.String())
	}
	var created userDTO
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created user: %v", err)
	}
	if !created.MustChangePassword {
		t.Fatalf("POST /api/users must_change_password = false, want true; body=%s", w.Body.String())
	}

	w = doAuthedJSON(t, h, "GET", "/api/users", adminTok, "")
	if w.Code != 200 {
		t.Fatalf("GET /api/users: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "password_hash") {
		t.Fatalf("GET /api/users exposed password_hash: %s", w.Body.String())
	}
	var listResp struct {
		Users []userDTO `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list users: %v", err)
	}
	byID := map[int64]userDTO{}
	for _, u := range listResp.Users {
		byID[u.ID] = u
	}
	if byID[adminID].MustChangePassword {
		t.Fatalf("GET /api/users rootadmin must_change_password = true, want false")
	}
	if !byID[created.ID].MustChangePassword {
		t.Fatalf("GET /api/users newadmin must_change_password = false, want true")
	}

	// 3. Login as flagged user returns 200 with must_change_password: true and a token.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"newadmin","password":"initial-pass-123"}`)
	if w.Code != 200 {
		t.Fatalf("login flagged user: %d %s", w.Code, w.Body.String())
	}
	flaggedTok, loginFlag := decodeLoginResp(t, w)
	if !loginFlag {
		t.Fatalf("login flagged user: must_change_password = false, want true; body=%s", w.Body.String())
	}
	claims, ok := parseSessionJWT(flaggedTok, s.jwtKey)
	if !ok || !claims.MustChangePassword {
		t.Fatalf("flagged JWT claims: ok=%v pwchg=%v, want true/true", ok, claims != nil && claims.MustChangePassword)
	}

	// 4. With flagged token:
	//    - GET /api/auth/me -> 200 with must_change_password: true
	//    - /api/health and /api/ready -> allowed (not 403)
	//    - GET /api/users (admin) and plain read-only GET (/api/tasks) -> 403
	w = doAuthedJSON(t, h, "GET", "/api/auth/me", flaggedTok, "")
	if w.Code != 200 {
		t.Fatalf("flagged GET /api/auth/me: %d %s", w.Code, w.Body.String())
	}
	_, gotUser, _, meFlag := decodeAuthMe(t, w)
	if gotUser != "newadmin" || !meFlag {
		t.Fatalf("flagged /api/auth/me: user=%q must_change_password=%v, want newadmin/true", gotUser, meFlag)
	}
	for _, probe := range []string{"/api/health", "/api/ready"} {
		if w := doAuthedJSON(t, h, "GET", probe, flaggedTok, ""); w.Code == 403 {
			t.Errorf("flagged GET %s: status=403, want allowed", probe)
		}
	}
	for _, tc := range []struct {
		name, method, path string
	}{
		{"admin list users", "GET", "/api/users"},
		{"read-only tasks list", "GET", "/api/tasks"},
		{"read-only settings", "GET", "/api/settings"},
	} {
		rec := doAuthedJSON(t, h, tc.method, tc.path, flaggedTok, "")
		if rec.Code != 403 {
			t.Errorf("flagged %s (%s %s): status=%d want 403; body=%s", tc.name, tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "Password change required before continuing") {
			t.Errorf("flagged %s: unexpected 403 body=%s", tc.name, rec.Body.String())
		}
	}

	// 5. Wrong current password on the flagged account -> 403 and flag stays set.
	w = doAuthedJSON(t, h, "POST", "/api/auth/change-password", flaggedTok,
		`{"old_password":"wrong-current-pass","new_password":"brand-new-pass-1"}`)
	if w.Code != 403 {
		t.Fatalf("wrong current password on flagged account: status=%d want 403; body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Current password is wrong") {
		t.Fatalf("wrong current password unexpected body=%s", w.Body.String())
	}
	uRow, err := s.m.pg.GetUserByID(created.ID)
	if err != nil || uRow == nil || !uRow.MustChangePassword {
		t.Fatalf("flag cleared after wrong current password: %+v, %v", uRow, err)
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", flaggedTok, ""); w.Code != 200 {
		t.Fatalf("flagged token dead after wrong current password: status=%d want 200", w.Code)
	}

	// 6. POST /api/auth/logout is allowed for a flagged token and revokes only that session.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"newadmin","password":"initial-pass-123"}`)
	if w.Code != 200 {
		t.Fatalf("second flagged login: %d %s", w.Code, w.Body.String())
	}
	logoutTok, _ := decodeLoginResp(t, w)
	if w := doAuthedJSON(t, h, "POST", "/api/auth/logout", logoutTok, ""); w.Code != 204 {
		t.Fatalf("flagged POST /api/auth/logout: status=%d want 204; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", logoutTok, ""); w.Code != 401 {
		t.Fatalf("logged-out flagged token: status=%d want 401", w.Code)
	}

	// 7. Correct POST /api/auth/change-password -> 200; old token is immediately dead (401).
	w = doAuthedJSON(t, h, "POST", "/api/auth/change-password", flaggedTok,
		`{"old_password":"initial-pass-123","new_password":"brand-new-pass-1"}`)
	if w.Code != 200 {
		t.Fatalf("flagged change-password: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", flaggedTok, ""); w.Code != 401 {
		t.Fatalf("old token after change-password: status=%d want 401", w.Code)
	}

	// 8. Re-login gives must_change_password: false, and previously refused routes now work.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"newadmin","password":"brand-new-pass-1"}`)
	if w.Code != 200 {
		t.Fatalf("re-login after change-password: %d %s", w.Code, w.Body.String())
	}
	freshTok, freshFlag := decodeLoginResp(t, w)
	if freshFlag {
		t.Fatalf("re-login after change-password: must_change_password = true, want false")
	}
	w = doAuthedJSON(t, h, "GET", "/api/auth/me", freshTok, "")
	if w.Code != 200 {
		t.Fatalf("fresh /api/auth/me: %d %s", w.Code, w.Body.String())
	}
	if _, _, _, f := decodeAuthMe(t, w); f {
		t.Fatalf("fresh /api/auth/me must_change_password = true, want false")
	}
	if w := doAuthedJSON(t, h, "GET", "/api/users", freshTok, ""); w.Code != 200 {
		t.Fatalf("previously refused GET /api/users after change: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "GET", "/api/tasks", freshTok, ""); w.Code != 200 {
		t.Fatalf("previously refused GET /api/tasks after change: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
}

func TestAdminResetPasswordSelfVsOther(t *testing.T) {
	s, h := newUsersAPITestServer(t)

	s.setupMu.Lock()
	s.setupToken = "fpc-reset-setup"
	s.setupMu.Unlock()
	w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"adminA","password":"adminA-pass-1234","setup_token":"fpc-reset-setup"}`)
	if w.Code != 200 {
		t.Fatalf("init adminA: %d %s", w.Code, w.Body.String())
	}
	adminATok := decodeToken(t, w)
	w = doAuthedJSON(t, h, "GET", "/api/auth/me", adminATok, "")
	adminAID, _, _, _ := decodeAuthMe(t, w)

	// Create user B and clear B's initial flag so we test reset-password setting it from false -> true.
	w = doAuthedJSON(t, h, "POST", "/api/users", adminATok,
		`{"username":"userB","password":"userB-initial-12","role":"readonly"}`)
	if w.Code != 201 {
		t.Fatalf("create userB: %d %s", w.Code, w.Body.String())
	}
	var userB userDTO
	if err := json.Unmarshal(w.Body.Bytes(), &userB); err != nil {
		t.Fatal(err)
	}
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"userB","password":"userB-initial-12"}`)
	bInitTok, _ := decodeLoginResp(t, w)
	if w := doAuthedJSON(t, h, "POST", "/api/auth/change-password", bInitTok,
		`{"old_password":"userB-initial-12","new_password":"userB-chosen-123"}`); w.Code != 200 {
		t.Fatalf("userB change-password: %d %s", w.Code, w.Body.String())
	}
	if u, _ := s.m.pg.GetUserByID(userB.ID); u == nil || u.MustChangePassword {
		t.Fatalf("userB should be unflagged before admin reset: %+v", u)
	}

	// Admin A resets ANOTHER user (user B) -> sets must_change_password = true.
	if w := doAuthedJSON(t, h, "POST", fmt.Sprintf("/api/users/%d/reset-password", userB.ID), adminATok,
		`{"new_password":"userB-admin-reset"}`); w.Code != 200 {
		t.Fatalf("admin reset userB: %d %s", w.Code, w.Body.String())
	}
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"userB","password":"userB-admin-reset"}`)
	if w.Code != 200 {
		t.Fatalf("login userB after admin reset: %d %s", w.Code, w.Body.String())
	}
	bResetTok, bResetFlag := decodeLoginResp(t, w)
	if !bResetFlag {
		t.Fatalf("userB after admin reset: must_change_password = false, want true")
	}
	if w := doAuthedJSON(t, h, "GET", "/api/tasks", bResetTok, ""); w.Code != 403 {
		t.Fatalf("userB GET /api/tasks after admin reset: status=%d want 403; body=%s", w.Code, w.Body.String())
	}

	// Admin A resets THEIR OWN password via /api/users/{adminAID}/reset-password -> does NOT set flag.
	if w := doAuthedJSON(t, h, "POST", fmt.Sprintf("/api/users/%d/reset-password", adminAID), adminATok,
		`{"new_password":"adminA-self-reset"}`); w.Code != 200 {
		t.Fatalf("admin self reset: %d %s", w.Code, w.Body.String())
	}
	// Old session is still revoked.
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", adminATok, ""); w.Code != 401 {
		t.Fatalf("admin old token after self reset: status=%d want 401", w.Code)
	}
	// Re-login as adminA: must_change_password is false and admin routes work immediately.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "",
		`{"username":"adminA","password":"adminA-self-reset"}`)
	if w.Code != 200 {
		t.Fatalf("adminA login after self reset: %d %s", w.Code, w.Body.String())
	}
	adminATok2, adminAFlag := decodeLoginResp(t, w)
	if adminAFlag {
		t.Fatalf("adminA self reset set must_change_password = true, want false")
	}
	if w := doAuthedJSON(t, h, "GET", "/api/users", adminATok2, ""); w.Code != 200 {
		t.Fatalf("adminA GET /api/users after self reset: status=%d want 200; body=%s", w.Code, w.Body.String())
	}
}

func TestLegacyTokenCarriesMustChangePasswordFromStore(t *testing.T) {
	store := newMemSessions()
	store.users[strings.ToLower(artexUsername)].MustChangePassword = true
	s := &Server{
		jwtKey:   []byte("0123456789abcdef0123456789abcdef"),
		sessions: store,
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	_, p, err := s.checkSessionPrincipal(tok)
	if err != nil {
		t.Fatalf("checkSessionPrincipal(legacy): %v", err)
	}
	if !p.MustChangePassword {
		t.Fatalf("legacy token principal MustChangePassword = false, want true from store")
	}
	// requireAuth blocks non-allowlisted paths for that legacy token too.
	rec := httptest.NewRecorder()
	s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})).ServeHTTP(rec, requestWithToken("GET", "/api/tasks", tok))
	if rec.Code != 403 {
		t.Fatalf("legacy flagged token GET /api/tasks: status=%d want 403; body=%s", rec.Code, rec.Body.String())
	}

	// Verify session-backed token with pwchg=true also carries it through sessionPrincipal.
	exp := time.Now().Add(time.Hour)
	if _, err := store.CreateSession("sid-fpc", 1, exp, "", ""); err != nil {
		t.Fatal(err)
	}
	jtiTok, err := signSessionJWTForUser(s.jwtKey, 1, artexUsername, 0, "sid-fpc", exp, true)
	if err != nil {
		t.Fatal(err)
	}
	_, p2, err := s.checkSessionPrincipal(jtiTok)
	if err != nil || !p2.MustChangePassword {
		t.Fatalf("session token principal = %+v, err=%v; want MustChangePassword=true", p2, err)
	}
	// Second check hits sessCache and preserves MustChangePassword=true.
	_, p3, err := s.checkSessionPrincipal(jtiTok)
	if err != nil || !p3.MustChangePassword {
		t.Fatalf("cached session token principal = %+v, err=%v; want MustChangePassword=true", p3, err)
	}

	_ = db.RoleAdmin // keep import explicit for clarity
}
