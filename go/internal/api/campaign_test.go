package api

// campaign_test.go —— 案件证据只读诊断端点（/api/campaign-evidence）。
//
// 用真实 httptest + 真实 *store.Store：要证明的是「manifest 失败只影响
// campaign_evidence 域，采集器健康与快照持久化两个域保持独立」。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

type campFixture struct {
	srv   *Server
	store *store.Store
	ts    *httptest.Server
	root  string // 默认允许根：<DataDir>/campaigns
}

func newCampFixture(t *testing.T, storeTune func(*store.Config), tune func(*Config)) *campFixture {
	t.Helper()
	dir := t.TempDir()
	sc := store.Config{DataDir: dir}
	if storeTune != nil {
		storeTune(&sc)
	}
	st, err := store.New(sc)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := Config{
		Store: st, Version: "test-1.0", Host: "testhost", User: "tester",
		Now: func() time.Time { return time.Unix(1700000000, 0) },
	}
	if tune != nil {
		tune(&cfg)
	}
	s := New(cfg)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &campFixture{srv: s, store: st, ts: ts, root: filepath.Join(dir, "campaigns")}
}

func (f *campFixture) get(t *testing.T, path string) (int, map[string]any, string) {
	t.Helper()
	resp, err := http.Get(f.ts.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("GET %s 返回非 JSON: %s", path, raw)
	}
	return resp.StatusCode, obj, string(raw)
}

// writeCampaign 在 <root>/<id>/evidence/ 下落一份可验证的 Kara manifest，
// 返回相对允许根的 manifest 路径。
func writeCampaign(t *testing.T, root, id, nature, content string) string {
	t.Helper()
	evDir := filepath.Join(root, id, "evidence")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(evDir, "sample.txt"), []byte(content), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	sum := sha256.Sum256([]byte(content))
	manifest := map[string]any{
		"schema":          "kara.evidence-manifest/v1",
		"campaign_id":     id,
		"data_nature":     nature,
		"profile":         "lab",
		"generated_at":    "2026-12-22T00:00:00Z",
		"verified_count":  1,
		"uncertain_count": 0,
		"blocked_count":   0,
		"last_error":      "",
		"entries": []map[string]any{{
			"path":        "evidence/sample.txt",
			"size":        len(content),
			"sha256":      hex.EncodeToString(sum[:]),
			"source":      "kara",
			"observed_at": "2026-12-22T00:00:00Z",
			"data_nature": nature,
		}},
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(evDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return id + "/evidence/manifest.json"
}

// TestCampaignEvidenceRoute 路由已注册，非 GET 返回 405。
func TestCampaignEvidenceRoute(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	found := false
	for _, r := range f.srv.Routes() {
		if r.Method == "GET" && r.Path == "/api/campaign-evidence" {
			found = true
		}
	}
	if !found {
		t.Fatal("Routes() 缺少 GET /api/campaign-evidence")
	}
	resp, err := http.Post(f.ts.URL+"/api/campaign-evidence?manifest=x", "application/json", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/campaign-evidence 状态=%d，期望 405", resp.StatusCode)
	}
}

// TestCampaignEvidenceRejectsInvalidPath 空/穿越/绝对路径必须拒绝，
// 且只能返回本域错误，不得当作可读文件路径。
func TestCampaignEvidenceRejectsInvalidPath(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	if err := os.MkdirAll(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	f.store.NoteCollector("process", true, 9, "")
	cases := []struct {
		name  string
		query string
		code  string
	}{
		{"empty", "", "unsafe_path"},
		{"traversal", "?manifest=" + url.QueryEscape("../../etc/passwd"), "unsafe_path"},
		{"encoded-traversal", "?manifest=%2e%2e%2f%2e%2e%2fetc%2fpasswd", "unsafe_path"},
		{"absolute", "?manifest=" + url.QueryEscape("/etc/passwd"), "unsafe_path"},
		{"missing", "?manifest=" + url.QueryEscape("no-such/evidence/manifest.json"), "manifest_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, obj, raw := f.get(t, "/api/campaign-evidence"+tc.query)
			if status != http.StatusOK {
				t.Fatalf("状态=%d，期望 200: %s", status, raw)
			}
			if obj["ok"] != false {
				t.Fatalf("ok=%v，期望 false: %s", obj["ok"], raw)
			}
			if got, _ := obj["error_code"].(string); got != tc.code {
				t.Fatalf("error_code=%q，期望 %q: %s", got, tc.code, raw)
			}
			if strings.Contains(raw, "/etc/passwd") {
				t.Fatalf("响应回显了绝对路径: %s", raw)
			}
			// 三个诊断域必须各自存在，且采集器健康不被翻成不可用。
			for _, key := range []string{"collectors", "persistence", "campaign_evidence", "evidence_hash_status"} {
				if _, ok := obj[key]; !ok {
					t.Fatalf("响应缺少键 %q: %s", key, raw)
				}
			}
			cols, _ := obj["collectors"].(map[string]any)
			proc, _ := cols["process"].(map[string]any)
			if proc == nil {
				t.Fatalf("collectors.process 丢失: %s", raw)
			}
			if proc["errors"] != float64(0) || proc["last_error"] != nil {
				t.Fatalf("manifest 错误污染了采集器健康: %v", proc)
			}
		})
	}
}

// TestCampaignEvidenceValidManifest 合法 manifest 读回 data_nature/hash/counts。
func TestCampaignEvidenceValidManifest(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	rel := writeCampaign(t, f.root, "camp-1", "synthetic_lab", "hello evidence")
	status, obj, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape(rel))
	if status != http.StatusOK {
		t.Fatalf("状态=%d: %s", status, raw)
	}
	if obj["ok"] != true {
		t.Fatalf("ok=%v，期望 true: %s", obj["ok"], raw)
	}
	if obj["data_nature"] != "synthetic_lab" {
		t.Fatalf("data_nature=%v: %s", obj["data_nature"], raw)
	}
	if obj["evidence_hash_status"] != "verified" {
		t.Fatalf("evidence_hash_status=%v: %s", obj["evidence_hash_status"], raw)
	}
	counts, _ := obj["counts"].(map[string]any)
	if counts == nil || counts["verified"] != float64(1) || counts["uncertain"] != float64(0) ||
		counts["blocked"] != float64(0) || counts["evidence"] != float64(1) {
		t.Fatalf("counts=%v: %s", obj["counts"], raw)
	}
	ce, _ := obj["campaign_evidence"].(map[string]any)
	sum, _ := ce["summary"].(map[string]any)
	if sum == nil || sum["campaign_id"] != "camp-1" {
		t.Fatalf("campaign_evidence.summary 缺 campaign_id: %s", raw)
	}
	if _, ok := ce["error_code"]; ok {
		t.Fatalf("成功状态不该带 error_code: %s", raw)
	}
	for _, key := range []string{"collectors", "persistence"} {
		if _, ok := obj[key]; !ok {
			t.Fatalf("响应缺少独立域 %q: %s", key, raw)
		}
	}
}

// TestCampaignEvidenceRecovery 后续合法 manifest 读取成功必须清除 evidence 错误。
func TestCampaignEvidenceRecovery(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	if err := os.MkdirAll(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	rel := writeCampaign(t, f.root, "camp-2", "synthetic_lab", "recover me")

	_, first, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape("camp-2/evidence/missing.json"))
	if first["ok"] != false || first["error_code"] != "manifest_missing" {
		t.Fatalf("第一次失败请求异常: %s", raw)
	}
	ce1, _ := first["campaign_evidence"].(map[string]any)
	if ce1["last_error"] == nil || ce1["last_error"] == "" {
		t.Fatalf("失败后缺 last_error: %s", raw)
	}

	_, second, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape(rel))
	if second["ok"] != true || second["evidence_hash_status"] != "verified" {
		t.Fatalf("恢复请求失败: %s", raw)
	}
	ce2, _ := second["campaign_evidence"].(map[string]any)
	if _, ok := ce2["last_error"]; ok {
		t.Fatalf("成功读取后 last_error 未清除: %s", raw)
	}
	if _, ok := ce2["error_code"]; ok {
		t.Fatalf("成功读取后 error_code 未清除: %s", raw)
	}
	if ls, _ := ce2["last_success"].(float64); ls <= 0 {
		t.Fatalf("成功读取后 last_success 未更新: %s", raw)
	}
	if sum, _ := ce2["summary"].(map[string]any); sum == nil {
		t.Fatalf("成功读取后 summary 缺失: %s", raw)
	}
}

// TestCampaignEvidenceIndependentDomains 三个失败域互不串台：
//   - 证据失败时采集器健康保持可用、持久化错误原样保留；
//   - 采集器恢复健康不能清除证据错误；
//   - 证据恢复成功也不能清除持久化错误。
func TestCampaignEvidenceIndependentDomains(t *testing.T) {
	f := newCampFixture(t,
		func(sc *store.Config) {
			sc.SnapshotWriter = func(string, []byte) error { return errors.New("disk full") }
		}, nil)
	if err := os.MkdirAll(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	f.store.SaveCollectorStatus([]store.CollectorStatus{{Name: "process", Runs: 3}})
	rel := writeCampaign(t, f.root, "camp-3", "synthetic_lab", "domain split")

	_, bad, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape("nope/evidence/manifest.json"))
	if bad["ok"] != false {
		t.Fatalf("缺失 manifest 应为失败: %s", raw)
	}
	cols, _ := bad["collectors"].(map[string]any)
	proc, _ := cols["process"].(map[string]any)
	if proc == nil || proc["errors"] != float64(0) || proc["runs"] != float64(3) {
		t.Fatalf("证据失败污染采集器健康: %s", raw)
	}
	pers, _ := bad["persistence"].(map[string]any)
	if pers == nil || !strings.Contains(asString(pers["last_error"]), "持久化失败") {
		t.Fatalf("持久化域应保持自己的错误: %s", raw)
	}
	ce, _ := bad["campaign_evidence"].(map[string]any)
	if asString(ce["error_code"]) == "" {
		t.Fatalf("证据域应有自己的错误: %s", raw)
	}

	// 采集器恢复健康（成功上报）并再次请求证据失败：证据错误仍在。
	f.store.NoteCollector("process", true, 5, "")
	_, bad2, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape("nope/evidence/manifest.json"))
	ce2, _ := bad2["campaign_evidence"].(map[string]any)
	if asString(ce2["error_code"]) == "" {
		t.Fatalf("采集器健康变化清除了证据错误: %s", raw)
	}
	pers2, _ := bad2["persistence"].(map[string]any)
	if pers2 == nil || !strings.Contains(asString(pers2["last_error"]), "持久化失败") {
		t.Fatalf("持久化域被证据请求影响: %s", raw)
	}

	// 证据恢复成功：证据错误清除，持久化错误保持不变。
	_, good, raw := f.get(t, "/api/campaign-evidence?manifest="+url.QueryEscape(rel))
	if good["ok"] != true {
		t.Fatalf("合法 manifest 应成功: %s", raw)
	}
	ce3, _ := good["campaign_evidence"].(map[string]any)
	if _, ok := ce3["error_code"]; ok {
		t.Fatalf("证据恢复后 error_code 未清除: %s", raw)
	}
	pers3, _ := good["persistence"].(map[string]any)
	if pers3 == nil || !strings.Contains(asString(pers3["last_error"]), "持久化失败") {
		t.Fatalf("证据恢复清除了持久化错误: %s", raw)
	}
	cols3, _ := good["collectors"].(map[string]any)
	proc3, _ := cols3["process"].(map[string]any)
	if proc3 == nil || proc3["errors"] != float64(0) {
		t.Fatalf("证据恢复污染采集器健康: %s", raw)
	}
}

// TestCampaignEvidenceConfiguredDefault 配置注入默认 manifest（相对允许根）。
func TestCampaignEvidenceConfiguredDefault(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	rel := writeCampaign(t, f.root, "camp-default", "real", "configured default")
	f2 := newCampFixture(t, nil, func(c *Config) {
		c.CampaignEvidenceManifest = rel
		c.CampaignEvidenceRoot = f.root
	})
	_, obj, raw := f2.get(t, "/api/campaign-evidence")
	if obj["ok"] != true || obj["data_nature"] != "real" || obj["evidence_hash_status"] != "verified" {
		t.Fatalf("配置默认 manifest 未生效: %s", raw)
	}
}

// TestCampaignEvidenceRejectsDefaultOutsideRoot 配置的默认 manifest 越出
// 允许根同样必须拒绝（不能借配置绕过 containment）。
func TestCampaignEvidenceRejectsDefaultOutsideRoot(t *testing.T) {
	f := newCampFixture(t, nil, nil)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(filepath.Join(outside, "evidence"), 0o700); err != nil {
		t.Fatal(err)
	}
	f2 := newCampFixture(t, nil, func(c *Config) {
		c.CampaignEvidenceRoot = f.root
		c.CampaignEvidenceManifest = filepath.Join(outside, "evidence", "manifest.json")
	})
	if err := os.MkdirAll(f.root, 0o700); err != nil {
		t.Fatal(err)
	}
	_, obj, raw := f2.get(t, "/api/campaign-evidence")
	if obj["ok"] != false || obj["error_code"] != "unsafe_path" {
		t.Fatalf("越界默认 manifest 未被拒绝: %s", raw)
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
