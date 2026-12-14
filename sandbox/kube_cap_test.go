package sandbox

import (
	"context"
	"reflect"
	"testing"
)

func fakeKubeNode(name string, ready, unschedulable bool, taints ...map[string]any) map[string]any {
	status := "False"
	if ready {
		status = "True"
	}
	spec := map[string]any{"unschedulable": unschedulable}
	if len(taints) > 0 {
		spec["taints"] = taints
	}
	return map[string]any{
		"metadata": map[string]any{"name": name},
		"spec":     spec,
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": status}},
		},
	}
}

func seedFakeWorkerPod(f *fakeKubeAPI, name, nodeName, phase, component string, deleting bool) {
	meta := map[string]any{
		"name": name,
		"labels": map[string]any{
			LabelManagedBy: ManagedByRunner,
			LabelComponent: component,
		},
	}
	if deleting {
		meta["deletionTimestamp"] = "2026-12-14T00:00:00Z"
	}
	f.mu.Lock()
	f.objs["pods"][name] = map[string]any{
		"metadata": meta,
		"spec":     map[string]any{"nodeName": nodeName},
		"status":   map[string]any{"phase": phase},
	}
	f.mu.Unlock()
}

func TestKubePerNodeTaskLimit(t *testing.T) {
	ctx := context.Background()

	t.Run("limit off adds no affinity", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
		}
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000001-aaaaaa", "node-a", "Running", ComponentWorker, false)
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000002-bbbbbb", "node-a", "Running", ComponentWorker, false)

		b := newTestKubeBackend(t, f, srv) // PerNodeTaskLimit defaults to 0
		if _, err := b.Exec(ctx, "t-off", execReq("true")); err != nil {
			t.Fatal(err)
		}
		kt := b.getTask("t-off")
		worker := f.obj("pods", kt.workerPod)
		if aff := dig(worker, "spec", "affinity"); aff != nil {
			t.Fatalf("limit off: worker affinity = %v, want nil", aff)
		}
	})

	t.Run("one node over cap sets hostname NotIn affinity", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
			fakeKubeNode("node-c", true, false),
		}
		// node-a has 2 live workers (1 Running + 1 Pending) -> at cap (2).
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000001-aaaaaa", "node-a", "Running", ComponentWorker, false)
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000002-bbbbbb", "node-a", "Pending", ComponentWorker, false)
		// node-b has 1 Running + 1 Failed + 1 terminating + 2 proxy pods -> live count 1 (< 2).
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000003-cccccc", "node-b", "Running", ComponentWorker, false)
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000004-dddddd", "node-b", "Failed", ComponentWorker, false)
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000005-eeeeee", "node-b", "Running", ComponentWorker, true)
		seedFakeWorkerPod(f, "artex-p-00000000000000000000000000000006-ffffff", "node-b", "Running", ComponentProxy, false)
		seedFakeWorkerPod(f, "artex-p-00000000000000000000000000000007-111111", "node-b", "Running", ComponentProxy, false)

		b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.PerNodeTaskLimit = 2 })
		if _, err := b.Exec(ctx, "t-cap", execReq("true")); err != nil {
			t.Fatal(err)
		}
		kt := b.getTask("t-cap")
		worker := f.obj("pods", kt.workerPod)
		proxy := f.obj("pods", kt.proxyPod)

		want := map[string]any{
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
		if got := dig(worker, "spec", "affinity"); !reflect.DeepEqual(got, want) {
			t.Fatalf("worker affinity =\n%#v\nwant\n%#v", got, want)
		}
		if aff := dig(proxy, "spec", "affinity"); aff != nil {
			t.Fatalf("proxy pod unexpectedly received affinity: %v", aff)
		}
	})

	t.Run("all schedulable nodes over cap omits affinity", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		f.nodes = []map[string]any{
			fakeKubeNode("node-a", true, false),
			fakeKubeNode("node-b", true, false),
			// Unschedulable / tainted / not-ready nodes must not trick us into
			// excluding every real schedulable node.
			fakeKubeNode("node-cordoned", true, true),
			fakeKubeNode("node-down", false, false),
			fakeKubeNode("node-cp", true, false, map[string]any{
				"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule",
			}),
		}
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000001-aaaaaa", "node-a", "Running", ComponentWorker, false)
		seedFakeWorkerPod(f, "artex-w-00000000000000000000000000000002-bbbbbb", "node-b", "Running", ComponentWorker, false)

		b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.PerNodeTaskLimit = 1 })
		if _, err := b.Exec(ctx, "t-full", execReq("true")); err != nil {
			t.Fatal(err)
		}
		kt := b.getTask("t-full")
		worker := f.obj("pods", kt.workerPod)
		if aff := dig(worker, "spec", "affinity"); aff != nil {
			t.Fatalf("all nodes over cap: worker affinity = %v, want nil (never deadlock)", aff)
		}
	})

	t.Run("KubeConfigFromEnv parses ARTEX_PER_NODE_TASK_LIMIT", func(t *testing.T) {
		t.Setenv(EnvPerNodeTaskLimit, "")
		cfg, err := KubeConfigFromEnv()
		if err != nil || cfg.PerNodeTaskLimit != 0 {
			t.Fatalf("unset: cfg=%d err=%v", cfg.PerNodeTaskLimit, err)
		}
		t.Setenv(EnvPerNodeTaskLimit, "3")
		cfg, err = KubeConfigFromEnv()
		if err != nil || cfg.PerNodeTaskLimit != 3 {
			t.Fatalf("valid: cfg=%d err=%v", cfg.PerNodeTaskLimit, err)
		}
		for _, bad := range []string{"-1", "abc"} {
			t.Setenv(EnvPerNodeTaskLimit, bad)
			if _, err := KubeConfigFromEnv(); err == nil {
				t.Fatalf("bad value %q accepted", bad)
			}
		}
	})
}
