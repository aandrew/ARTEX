package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// The Hosts screen route is a pure read: the read-only role sees exactly the
// body an admin sees, a runner error surfaces as 502, and a deployment
// without a runner says so with 503 instead of an empty fleet.
func TestSandboxNodesRoleSplitAndErrors(t *testing.T) {
	s, h, adminTok, roTok := newBareRoleServer(t)
	stub := &stubSandboxClient{nodes: []sandbox.NodeInfo{
		{Name: "artex-2", Ready: true, InternalIP: "10.0.0.2", Version: "v1.34.0+k3s1"},
		{Name: "artex-3", Taints: []string{"key=value:NoSchedule"}},
	}}
	s.sandboxClient = stub

	assertNodes := func(w *httptest.ResponseRecorder, label string) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", label, w.Code, w.Body.String())
		}
		var out sandbox.NodesResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(out.Nodes) != 2 || out.Nodes[0].Name != "artex-2" || !out.Nodes[0].Ready ||
			out.Nodes[0].InternalIP != "10.0.0.2" || out.Nodes[0].Version != "v1.34.0+k3s1" ||
			len(out.Nodes[1].Taints) != 1 || out.Nodes[1].Taints[0] != "key=value:NoSchedule" {
			t.Fatalf("%s: nodes = %+v", label, out.Nodes)
		}
	}
	assertNodes(doAuthedJSON(t, h, "GET", "/api/sandbox/nodes", roTok, ""), "read-only")
	assertNodes(doAuthedJSON(t, h, "GET", "/api/sandbox/nodes", adminTok, ""), "admin")

	// A runner that cannot be reached: 502 for both roles.
	s.sandboxClient = &stubSandboxClient{nodesEr: errors.New("runner unreachable")}
	if w := doAuthedJSON(t, h, "GET", "/api/sandbox/nodes", roTok, ""); w.Code != http.StatusBadGateway {
		t.Fatalf("runner error: status=%d body=%s", w.Code, w.Body.String())
	}

	// No runner configured (ARTEX_SANDBOX=off): 503, never an empty list.
	s.sandboxClient = nil
	if w := doAuthedJSON(t, h, "GET", "/api/sandbox/nodes", adminTok, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no client: status=%d body=%s", w.Code, w.Body.String())
	}
}
