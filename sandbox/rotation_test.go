package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"testing"
)

// bindFakeWorkerPods updates fakeKubeAPI so every created worker pod receives
// spec.nodeName chosen from nodes (respecting any kubernetes.io/hostname NotIn
// nodeAffinity on the pod).
func bindFakeWorkerPods(f *fakeKubeAPI, nodes ...string) {
	// Helper used by tests after Exec/Rotate: assigns spec.nodeName to any
	// unbound worker pod in f.objs["pods"] using the first node not excluded.
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.objs["pods"] {
		spec, _ := o["spec"].(map[string]any)
		if spec == nil {
			continue
		}
		if cur, _ := spec["nodeName"].(string); cur != "" {
			continue
		}
		excluded := podExcludedHostnames(o)
		for _, n := range nodes {
			if !slices.Contains(excluded, n) {
				spec["nodeName"] = n
				break
			}
		}
	}
}

func podExcludedHostnames(o map[string]any) []string {
	terms, _ := dig(o, "spec", "affinity", "nodeAffinity", "requiredDuringSchedulingIgnoredDuringExecution", "nodeSelectorTerms").([]any)
	var out []string
	for _, term := range terms {
		exprs, _ := dig(term, "matchExpressions").([]any)
		for _, expr := range exprs {
			if dig(expr, "key") == "kubernetes.io/hostname" && dig(expr, "operator") == "NotIn" {
				if vals, ok := dig(expr, "values").([]any); ok {
					for _, v := range vals {
						if s, ok := v.(string); ok {
							out = append(out, s)
						}
					}
				}
			}
		}
	}
	return out
}

func TestPlacementReportingBothBackends(t *testing.T) {
	ctx := context.Background()

	t.Run("kubernetes backend reports scheduled worker nodeName", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
		}
		b := newTestKubeBackend(t, f, srv)
		if _, err := b.Exec(ctx, "t-place", execReq("true")); err != nil {
			t.Fatal(err)
		}
		bindFakeWorkerPods(f, "node-a", "node-b")

		rs, err := NewRunnerServer("tok", "test", b)
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()

		client := NewClient(runnerSrv.URL, "tok")
		p, err := client.Placement(ctx, "t-place")
		if err != nil {
			t.Fatalf("Placement: %v", err)
		}
		if p.TaskID != "t-place" || p.NodeName != "node-a" || p.Backend != BackendKubernetes {
			t.Fatalf("placement = %+v, want task=t-place node=node-a backend=kubernetes", p)
		}

		// Unknown task returns ErrNotFound.
		if _, err := client.Placement(ctx, "t-missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing task placement err = %v, want ErrNotFound", err)
		}

		// Missing bearer token returns 401.
		noAuthClient := NewClient(runnerSrv.URL, "")
		if _, err := noAuthClient.Placement(ctx, "t-place"); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("unauth placement err = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("docker backend reports runner host", func(t *testing.T) {
		db := NewDockerBackend(DockerConfig{SocketPath: "/nonexistent/docker.sock"})
		rs, err := NewRunnerServer("tok", "test", db)
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()

		client := NewClient(runnerSrv.URL, "tok")
		p, err := client.Placement(ctx, "t-docker")
		if err != nil {
			t.Fatalf("docker Placement: %v", err)
		}
		wantHost, _ := os.Hostname()
		if p.TaskID != "t-docker" || p.NodeName != wantHost || p.Backend != BackendDocker {
			t.Fatalf("docker placement = %+v, want host=%q backend=docker", p, wantHost)
		}

		// Docker backend does not implement TaskRotator -> 501 / ErrNotSupported.
		if _, err := client.Rotate(ctx, "t-docker", RotateRequest{ExcludeNodes: []string{wantHost}}); !errors.Is(err, ErrNotSupported) {
			t.Fatalf("docker Rotate err = %v, want ErrNotSupported", err)
		}
	})

	t.Run("non-reporting backend answers 501 ErrNotSupported", func(t *testing.T) {
		rs, err := NewRunnerServer("tok", "test", newFakeBackend())
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()

		client := NewClient(runnerSrv.URL, "tok")
		if _, err := client.Placement(ctx, "t1"); !errors.Is(err, ErrNotSupported) {
			t.Fatalf("non-reporter placement err = %v, want ErrNotSupported", err)
		}
		if _, err := client.Rotate(ctx, "t1", RotateRequest{ExcludeNodes: []string{"node-a"}}); !errors.Is(err, ErrNotSupported) {
			t.Fatalf("non-rotator rotate err = %v, want ErrNotSupported", err)
		}
	})
}

func TestKubeRotateExclusionAffinityAndGuards(t *testing.T) {
	ctx := context.Background()

	t.Run("rotate recreates worker with single-term NotIn affinity and preserves admission shape", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
			fakeKubeNode("node-c", true, false),
		}
		b := newTestKubeBackend(t, f, srv)
		if _, err := b.Exec(ctx, "t-rot", execReq("true")); err != nil {
			t.Fatal(err)
		}
		oldWorker := b.getTask("t-rot").workerPod
		oldProxy := b.getTask("t-rot").proxyPod
		bindFakeWorkerPods(f, "node-a", "node-b", "node-c")

		rs, err := NewRunnerServer("tok", "test", b)
		if err != nil {
			t.Fatal(err)
		}
		runnerSrv := httptest.NewServer(rs.Handler())
		defer runnerSrv.Close()
		client := NewClient(runnerSrv.URL, "tok")

		resp, err := client.Rotate(ctx, "t-rot", RotateRequest{ExcludeNodes: []string{"node-a"}})
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		if !resp.Rotated {
			t.Fatalf("Rotate response = %+v, want Rotated=true", resp)
		}
		kt := b.getTask("t-rot")
		if kt.workerPod == oldWorker || kt.proxyPod == oldProxy {
			t.Fatalf("expected fresh pods after rotate: old=(%s,%s) new=(%s,%s)", oldWorker, oldProxy, kt.workerPod, kt.proxyPod)
		}
		if f.obj("pods", oldWorker) != nil || f.obj("pods", oldProxy) != nil {
			t.Fatalf("old pods were not deleted on rotate")
		}

		worker := f.obj("pods", kt.workerPod)
		proxy := f.obj("pods", kt.proxyPod)
		wantAff := map[string]any{
			"nodeAffinity": map[string]any{
				"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
					"nodeSelectorTerms": []any{map[string]any{
						"matchExpressions": []any{map[string]any{
							"key":      "kubernetes.io/hostname",
							"operator": "NotIn",
							"values":   []any{"node-a"},
						}},
					}},
				},
			},
		}
		if got := dig(worker, "spec", "affinity"); !reflect.DeepEqual(got, wantAff) {
			t.Fatalf("worker affinity =\n%#v\nwant\n%#v", got, wantAff)
		}
		if aff := dig(proxy, "spec", "affinity"); aff != nil {
			t.Fatalf("proxy pod unexpectedly received affinity: %v", aff)
		}
	})

	t.Run("combines per-task exclusion with per-node cap into single NotIn term", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
			fakeKubeNode("node-c", true, false),
		}
		// node-c is already at cap (1).
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000001-aaaaaa", "node-c", "Running", ComponentWorker, false)
		b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.PerNodeTaskLimit = 1 })

		if _, err := b.Exec(ctx, "t-combo", execReq("true")); err != nil {
			t.Fatal(err)
		}
		bindFakeWorkerPods(f, "node-a", "node-b", "node-c")

		// Rotate t-combo off node-a -> combined exclusion must be [node-a, node-c], leaving node-b.
		resp, err := b.Rotate(ctx, "t-combo", RotateRequest{ExcludeNodes: []string{"node-a"}})
		if err != nil || !resp.Rotated {
			t.Fatalf("Rotate = %+v err=%v", resp, err)
		}
		worker := f.obj("pods", b.getTask("t-combo").workerPod)
		got := podExcludedHostnames(worker)
		if !reflect.DeepEqual(got, []string{"node-a", "node-c"}) {
			t.Fatalf("combined excluded hostnames = %v, want [node-a node-c]", got)
		}
	})

	t.Run("all schedulable nodes excluded is a safe no-op", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
			fakeKubeNode("node-cordoned", true, true),
		}
		b := newTestKubeBackend(t, f, srv)
		if _, err := b.Exec(ctx, "t-deadlock", execReq("true")); err != nil {
			t.Fatal(err)
		}
		oldWorker := b.getTask("t-deadlock").workerPod

		resp, err := b.Rotate(ctx, "t-deadlock", RotateRequest{ExcludeNodes: []string{"node-a", "node-b"}})
		if err != nil {
			t.Fatalf("Rotate err = %v", err)
		}
		if resp.Rotated || resp.Reason != "no_alternative_node" {
			t.Fatalf("Rotate = %+v, want Rotated=false reason=no_alternative_node", resp)
		}
		if b.getTask("t-deadlock").workerPod != oldWorker || f.obj("pods", oldWorker) == nil {
			t.Fatal("all-nodes-excluded no-op unexpectedly deleted existing worker")
		}
	})

	t.Run("rejects invalid hostname in ExcludeNodes", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
		}
		b := newTestKubeBackend(t, f, srv)
		if _, err := b.Rotate(ctx, "t-bad", RotateRequest{ExcludeNodes: []string{"bad host!"}}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("bad hostname err = %v, want ErrBadRequest", err)
		}
	})

	t.Run("old runner 404 degrades cleanly via Client", func(t *testing.T) {
		oldRunner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer oldRunner.Close()
		client := NewClient(oldRunner.URL, "tok")
		if _, err := client.Placement(ctx, "t1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("old runner placement err = %v, want ErrNotFound", err)
		}
		if _, err := client.Rotate(ctx, "t1", RotateRequest{ExcludeNodes: []string{"node-a"}}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("old runner rotate err = %v, want ErrNotFound", err)
		}
	})
}
