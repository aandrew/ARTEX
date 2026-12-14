package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// nodesBackend is a Backend that also implements NodesLister.
type nodesBackend struct {
	*fakeBackend
	nodes   []NodeInfo
	nodesEr error
}

func (b *nodesBackend) Nodes(context.Context) ([]NodeInfo, error) { return b.nodes, b.nodesEr }

func getNodes(t *testing.T, url, token string) (int, NodesResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url+"/v1/nodes", nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out NodesResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
	}
	return resp.StatusCode, out
}

// GET /v1/nodes needs the bearer token, answers 501 on a backend that cannot
// list hosts, 502 when the backend errors, and lists the nodes otherwise.
func TestRunnerNodesEndpoint(t *testing.T) {
	// 1. No token: 401.
	rs, err := NewRunnerServer("token", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	if code, _ := getNodes(t, srv.URL, ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d, want 401", code)
	}

	// 2. A backend without NodesLister: 501, not an empty fleet.
	if code, _ := getNodes(t, srv.URL, "token"); code != http.StatusNotImplemented {
		t.Fatalf("non-lister backend: %d, want 501", code)
	}

	// 3. A listing backend: the nodes, verbatim.
	rs2, err := NewRunnerServer("token", "test", &nodesBackend{fakeBackend: newFakeBackend(),
		nodes: []NodeInfo{{Name: "artex-1", Ready: true, InternalIP: "10.0.0.1", Version: "v1.34.0+k3s1"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(rs2.Handler())
	defer srv2.Close()
	code, out := getNodes(t, srv2.URL, "token")
	if code != http.StatusOK {
		t.Fatalf("lister backend: %d, want 200", code)
	}
	if len(out.Nodes) != 1 || out.Nodes[0].Name != "artex-1" || !out.Nodes[0].Ready ||
		out.Nodes[0].InternalIP != "10.0.0.1" || out.Nodes[0].Version != "v1.34.0+k3s1" {
		t.Fatalf("nodes = %+v", out.Nodes)
	}

	// 4. A listing backend with a nil slice: an empty list, not null.
	rs3, _ := NewRunnerServer("token", "test", &nodesBackend{fakeBackend: newFakeBackend()})
	srv3 := httptest.NewServer(rs3.Handler())
	defer srv3.Close()
	if _, out := getNodes(t, srv3.URL, "token"); len(out.Nodes) != 0 {
		t.Fatalf("nodes = %+v, want empty", out.Nodes)
	}

	// 5. A listing backend that errors: 502.
	rs4, _ := NewRunnerServer("token", "test", &nodesBackend{fakeBackend: newFakeBackend(), nodesEr: context.DeadlineExceeded})
	srv4 := httptest.NewServer(rs4.Handler())
	defer srv4.Close()
	if code, _ := getNodes(t, srv4.URL, "token"); code != http.StatusBadGateway {
		t.Fatalf("erroring backend: %d, want 502", code)
	}
}

// The projection of the API's node objects: Ready condition, InternalIP
// address, kubelet version, taints as key=value:effect, unschedulable.
func TestKubeNodeListInfos(t *testing.T) {
	doc := `{"items":[{"metadata":{"name":"artex-1"},"spec":{"unschedulable":true,
		"taints":[{"key":"node-role.kubernetes.io/control-plane","effect":"NoSchedule"}]},
		"status":{"nodeInfo":{"kubeletVersion":"v1.34.0+k3s1"},
		"addresses":[{"type":"Hostname","address":"artex-1"},{"type":"InternalIP","address":"10.0.0.1"}],
		"conditions":[{"type":"Ready","status":"True"},{"type":"MemoryPressure","status":"False"}]}},
		{"metadata":{"name":"artex-2"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`
	var list kubeNodeList
	if err := json.Unmarshal([]byte(doc), &list); err != nil {
		t.Fatal(err)
	}
	got := list.infos()
	if len(got) != 2 {
		t.Fatalf("nodes = %+v", got)
	}
	n1, n2 := got[0], got[1]
	if !n1.Ready || n1.InternalIP != "10.0.0.1" || n1.Version != "v1.34.0+k3s1" || !n1.Unschedulable {
		t.Fatalf("artex-1 = %+v", n1)
	}
	if len(n1.Taints) != 1 || n1.Taints[0] != "node-role.kubernetes.io/control-plane:NoSchedule" {
		t.Fatalf("artex-1 taints = %v", n1.Taints)
	}
	if n2.Ready || n2.Name != "artex-2" || n2.InternalIP != "" || len(n2.Taints) != 0 {
		t.Fatalf("artex-2 = %+v", n2)
	}
}
