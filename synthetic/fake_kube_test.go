package synthetic

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/gorilla/websocket"
)

const kubeProbeBlockedToken = "artex-probe:blocked"

// fakeKubeAPI is a TLS fake Kubernetes API server that simulates pod/service/
// networkpolicy CRUD, pods/exec over WebSocket, /api/v1/nodes inventory, and
// kube-scheduler placement (DoNotSchedule hostname spread + kubernetes.io/hostname
// NotIn nodeAffinity) so spec.nodeName is assigned deterministically on create.
type fakeKubeAPI struct {
	t      *testing.T
	ns     string
	token  string
	srv    *httptest.Server
	caPath string
	tkPath string

	mu          sync.Mutex
	objs        map[string]map[string]map[string]any // kind -> name -> object
	nodes       []map[string]any
	ops         []string
	killedPods  []string
	execFn      func(pod, node string, argv []string) (stdout, stderr string, exit int)
	nextIP      int
	rv          int
	workerOrder []string // worker pods created in order
}

func fakeNode(name string, ready, unschedulable bool, ip string) map[string]any {
	status := "False"
	if ready {
		status = "True"
	}
	return map[string]any{
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"unschedulable": unschedulable},
		"status": map[string]any{
			"nodeInfo":   map[string]any{"kubeletVersion": "v1.34.0+k3s1"},
			"addresses":  []any{map[string]any{"type": "InternalIP", "address": ip}},
			"conditions": []any{map[string]any{"type": "Ready", "status": status}},
		},
	}
}

func newFakeKubeAPI(t *testing.T, nodes ...map[string]any) *fakeKubeAPI {
	t.Helper()
	f := &fakeKubeAPI{
		t:      t,
		ns:     "artex",
		token:  "synthetic-sa-token",
		objs:   map[string]map[string]map[string]any{"pods": {}, "services": {}, "networkpolicies": {}},
		nodes:  append([]map[string]any(nil), nodes...),
		nextIP: 10,
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	dir := t.TempDir()
	f.caPath = filepath.Join(dir, "ca.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw})
	if err := os.WriteFile(f.caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	f.tkPath = filepath.Join(dir, "token")
	if err := os.WriteFile(f.tkPath, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fakeKubeAPI) setNodes(nodes ...map[string]any) {
	f.mu.Lock()
	f.nodes = append([]map[string]any(nil), nodes...)
	f.mu.Unlock()
}

func (f *fakeKubeAPI) pod(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objs["pods"][name]
}

func (f *fakeKubeAPI) workerPods() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, o := range f.objs["pods"] {
		if dig(o, "metadata", "labels", sandbox.LabelComponent) == sandbox.ComponentWorker {
			out = append(out, o)
		}
	}
	return out
}

func (f *fakeKubeAPI) killedSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.killedPods...)
}

var syntheticKubePathRE = regexp.MustCompile(`^/(?:api/v1|apis/networking\.k8s\.io/v1)/namespaces/([^/]+)/(pods|services|networkpolicies)(?:/([^/]+))?(?:/(exec))?$`)

func (f *fakeKubeAPI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, `{"reason":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes" {
		f.mu.Lock()
		items := append([]map[string]any(nil), f.nodes...)
		f.mu.Unlock()
		if items == nil {
			items = []map[string]any{}
		}
		writeKubeJSON(w, map[string]any{"items": items})
		return
	}
	m := syntheticKubePathRE.FindStringSubmatch(r.URL.Path)
	if m == nil {
		http.Error(w, "no route "+r.URL.Path, http.StatusNotFound)
		return
	}
	ns, kind, name, sub := m[1], m[2], m[3], m[4]
	if ns != f.ns {
		http.Error(w, "forbidden namespace "+ns, http.StatusForbidden)
		return
	}
	if sub == "exec" {
		f.serveExec(w, r, name)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	store := f.objs[kind]
	switch {
	case r.Method == http.MethodGet && name == "":
		sel := r.URL.Query().Get("labelSelector")
		items := []any{}
		for _, o := range store {
			if matchLabels(o, sel) {
				items = append(items, o)
			}
		}
		writeKubeJSON(w, map[string]any{"items": items})
	case r.Method == http.MethodGet:
		o, ok := store[name]
		if !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		writeKubeJSON(w, o)
	case r.Method == http.MethodPost:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		meta := o["metadata"].(map[string]any)
		n := meta["name"].(string)
		if _, exists := store[n]; exists {
			http.Error(w, `{"reason":"AlreadyExists"}`, http.StatusConflict)
			return
		}
		f.finalizeLocked(kind, n, o)
		f.rv++
		meta["uid"] = fmt.Sprintf("uid-%d", f.rv)
		meta["resourceVersion"] = strconv.Itoa(f.rv)
		store[n] = o
		f.ops = append(f.ops, "create "+kind+"/"+n)
		writeKubeJSON(w, o)
	case r.Method == http.MethodPut:
		var o map[string]any
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		cur, exists := store[name]
		if !exists {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		meta := o["metadata"].(map[string]any)
		f.rv++
		meta["uid"] = dig(cur, "metadata", "uid")
		meta["resourceVersion"] = strconv.Itoa(f.rv)
		store[name] = o
		f.ops = append(f.ops, "update "+kind+"/"+name)
		writeKubeJSON(w, o)
	case r.Method == http.MethodDelete:
		if _, ok := store[name]; !ok {
			http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
			return
		}
		delete(store, name)
		f.ops = append(f.ops, "delete "+kind+"/"+name)
		writeKubeJSON(w, map[string]any{"status": "Success"})
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

// finalizeLocked simulates kube-scheduler binding for pods (honoring NotIn
// hostname nodeAffinity and topologySpreadConstraints) and ClusterIP assignment
// for services.
func (f *fakeKubeAPI) finalizeLocked(kind, name string, o map[string]any) {
	switch kind {
	case "services":
		f.nextIP++
		o["spec"].(map[string]any)["clusterIP"] = fmt.Sprintf("10.43.0.%d", f.nextIP)
	case "pods":
		spec := o["spec"].(map[string]any)
		chosen := f.schedulePodLocked(o)
		if chosen == "" {
			o["status"] = map[string]any{"phase": "Pending"}
			return
		}
		spec["nodeName"] = chosen
		o["status"] = map[string]any{
			"phase":             "Running",
			"containerStatuses": []any{map[string]any{"ready": true, "state": map[string]any{}}},
		}
		if dig(o, "metadata", "labels", sandbox.LabelComponent) == sandbox.ComponentWorker {
			f.workerOrder = append(f.workerOrder, name)
		}
	}
}

func (f *fakeKubeAPI) schedulePodLocked(pod map[string]any) string {
	excluded := excludedHostnames(pod)
	var eligible []string
	for _, n := range f.nodes {
		name, _ := dig(n, "metadata", "name").(string)
		if name == "" || slices.Contains(excluded, name) {
			continue
		}
		if unsched, _ := dig(n, "spec", "unschedulable").(bool); unsched {
			continue
		}
		if !nodeIsReady(n) {
			continue
		}
		eligible = append(eligible, name)
	}
	if len(eligible) == 0 {
		return ""
	}
	sort.Strings(eligible)

	// Count existing pods per node matching component (for worker spread) or all runner pods.
	isWorker := dig(pod, "metadata", "labels", sandbox.LabelComponent) == sandbox.ComponentWorker
	counts := map[string]int{}
	for _, existing := range f.objs["pods"] {
		if dig(existing, "metadata", "deletionTimestamp") != nil {
			continue
		}
		if isWorker && dig(existing, "metadata", "labels", sandbox.LabelComponent) != sandbox.ComponentWorker {
			continue
		}
		if nodeName, _ := dig(existing, "spec", "nodeName").(string); nodeName != "" {
			counts[nodeName]++
		}
	}

	best := eligible[0]
	bestCount := counts[best]
	for _, candidate := range eligible[1:] {
		if c := counts[candidate]; c < bestCount {
			best = candidate
			bestCount = c
		}
	}
	return best
}

func nodeIsReady(n map[string]any) bool {
	conds, _ := dig(n, "status", "conditions").([]any)
	for _, c := range conds {
		if dig(c, "type") == "Ready" {
			return dig(c, "status") == "True"
		}
	}
	return false
}

func excludedHostnames(o map[string]any) []string {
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

func (f *fakeKubeAPI) serveExec(w http.ResponseWriter, r *http.Request, pod string) {
	f.mu.Lock()
	o, ok := f.objs["pods"][pod]
	nodeName := ""
	if ok {
		nodeName, _ = dig(o, "spec", "nodeName").(string)
	}
	fn := f.execFn
	f.mu.Unlock()
	if !ok {
		http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound)
		return
	}
	argv := r.URL.Query()["command"]
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "--kill-uid") {
		f.mu.Lock()
		f.killedPods = append(f.killedPods, pod)
		f.mu.Unlock()
	}

	up := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"}}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	stdout, stderr, exit := "", "", 0
	switch {
	case strings.Contains(joined, kubeProbeBlockedToken):
		stdout = kubeProbeBlockedToken + "\n"
	case strings.Contains(joined, "--kill-uid"):
		stdout = "killed\n"
	case strings.Contains(joined, "/dev/tcp/") || strings.Contains(joined, "getent"):
		stdout = "ok\n"
	case fn != nil:
		stdout, stderr, exit = fn(pod, nodeName, argv)
	default:
		stdout = fmt.Sprintf("node=%s argv=%s\n", nodeName, joined)
	}

	if stdout != "" {
		_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{1}, []byte(stdout)...))
	}
	if stderr != "" {
		_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{2}, []byte(stderr)...))
	}
	var st map[string]any
	if exit == 0 {
		st = map[string]any{"status": "Success"}
	} else {
		st = map[string]any{
			"status":  "Failure",
			"reason":  "NonZeroExitCode",
			"message": "command exited non-zero",
			"details": map[string]any{"causes": []any{map[string]any{"reason": "ExitCode", "message": strconv.Itoa(exit)}}},
		}
	}
	raw, _ := json.Marshal(st)
	_ = conn.WriteMessage(websocket.BinaryMessage, append([]byte{3}, raw...))
	_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
}

func matchLabels(o map[string]any, sel string) bool {
	if sel == "" {
		return true
	}
	labels, _ := dig(o, "metadata", "labels").(map[string]any)
	for _, term := range strings.Split(sel, ",") {
		k, v, _ := strings.Cut(term, "=")
		if labels[k] != v {
			return false
		}
	}
	return true
}

func writeKubeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			v = m[k]
		case int:
			s, ok := v.([]any)
			if !ok || k >= len(s) {
				return nil
			}
			v = s[k]
		}
	}
	return v
}
