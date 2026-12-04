package webui

// webui_test.go —— 内嵌资源可读性与静态服务语义测试。
//
// 重点不是「能不能返回 200」，而是三件容易在迁移中悄悄坏掉的事：
//  1. embed 真的把前端打进去了（清单齐全、非空、没有把 .bak-wall 带进来）
//  2. "/" 落到 index.html、未知路径 404、api/ 前缀 404 的文案与 Python 一致
//  3. 路径穿越被挡住（".." 不能读到 MIGRATION.md 之类仓库文件）

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// wantFiles 前端发布清单。少一个都会让控制台某块功能白屏，所以逐个钉住。
var wantFiles = []string{
	"aegis-artex.css",
	"app.js",
	"apple-touch-icon.png",
	"artex.css",
	"favicon-32.png",
	"favicon.svg",
	"index.html",
	"style.css",
	"tokens.css",
	"wing.svg",
}

func TestEmbedHasAllAssets(t *testing.T) {
	got := map[string]bool{}
	for _, p := range List() {
		got[p] = true
	}
	for _, f := range wantFiles {
		if !got[f] {
			t.Fatalf("embed 缺少 %s（现有：%v）", f, List())
		}
	}
	for _, f := range wantFiles {
		b, err := Files().Open(f)
		if err != nil {
			t.Fatalf("打开 %s 失败: %v", f, err)
		}
		st, err := b.Stat()
		if err != nil {
			t.Fatalf("stat %s 失败: %v", f, err)
		}
		if st.Size() == 0 {
			t.Fatalf("%s 是空文件", f)
		}
		_ = b.Close()
	}
}

func TestEmbedExcludesBackups(t *testing.T) {
	for _, p := range List() {
		if strings.Contains(p, ".bak") {
			t.Fatalf("备份文件被打进 embed 了: %s", p)
		}
	}
}

func TestIndexHTMLReadable(t *testing.T) {
	b := IndexHTML()
	if len(b) == 0 {
		t.Fatal("index.html 为空")
	}
	s := string(b)
	for _, want := range []string{"<html", "app.js", "style.css"} {
		if !strings.Contains(s, want) {
			t.Fatalf("index.html 缺少 %q", want)
		}
	}
}

// TestTopbarActionsAreWiredToRealEndpoints 2026-12-03 起 Web 是入口：
// 顶栏不许再有「不可用」占位按钮，每个动作都必须指向已注册的真端点。
func TestTopbarActionsAreWiredToRealEndpoints(t *testing.T) {
	s := string(IndexHTML())
	if strings.Contains(s, "不可用") {
		t.Fatal("index.html 仍有「不可用」占位按钮：Web 是入口后不允许摆设控件")
	}
	start := strings.Index(s, `id="btn-selftest"`)
	if start < 0 {
		t.Fatal("index.html 缺少通道自检按钮 #btn-selftest")
	}
	end := strings.IndexByte(s[start:], '>')
	if end < 0 {
		t.Fatal("自检按钮没有完整标签")
	}
	tag := s[start : start+end]
	if strings.Contains(tag, "disabled") {
		t.Fatalf("自检按钮仍是 disabled：%s>", tag)
	}
	if !strings.Contains(s, `href="/api/report.md"`) {
		t.Fatal("导出动作必须直接链到真端点 /api/report.md")
	}
	if !strings.Contains(s, `data-view="inquiry">答复卡`) {
		t.Fatal("导航第一项必须是「答复卡」（Web 是入口，第一屏就是可带走的卡）")
	}

	b, err := fs.ReadFile(Files(), "app.js")
	if err != nil {
		t.Fatalf("读取 app.js 失败: %v", err)
	}
	app := string(b)
	for _, want := range []string{
		"API('/api/answer')",
		"API('/api/selftest', { method: 'POST' })",
		"renderCardView(S.card)",
		"renderSelfTestPanel()",
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("app.js 缺少真实接线 %q", want)
		}
	}
}

func TestFrontendKeepsEvidenceAndUnknownStatesExplicit(t *testing.T) {
	b, err := fs.ReadFile(Files(), "app.js")
	if err != nil {
		t.Fatalf("读取 app.js 失败: %v", err)
	}
	s := string(b)
	// app.js 是 go:embed 的静态资源，Go 无法执行 JS；这里断言映射表达式而非渲染结果。
	for _, want := range []string{
		"const evidenceDisplayLimit = 50;",
		"limit=${evidenceDisplayLimit}",
		"data-state=\"empty\"",
		"item.state === 'unknown' ? 'insufficient' : stateClass(item.state)",
		"slice(0, evidenceDisplayLimit)",
		"hasValue(b.conclusion) ? text(b.conclusion) : '证据不足'",
		"renderCardEvidence(b)",
		"data-blindspot",
		`data-provenance-focus="traceable"`,
		`data-provenance-focus="unreviewed"`,
		"evidenceFocus",
		"focusedEvidenceItems",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("app.js 缺少前端证据契约 %q", want)
		}
	}
}

func TestDigestStable(t *testing.T) {
	a, b := Digest(), Digest()
	if a != b {
		t.Fatalf("Digest 不稳定: %s vs %s", a, b)
	}
	if len(a) != 12 {
		t.Fatalf("Digest 长度=%d, 期望 12", len(a))
	}
}

func TestServeIndexAtRoot(t *testing.T) {
	for _, p := range []string{"/", ""} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = p // 覆盖 "" 这个分支：Python 侧 path in ("/", "") 都当首页
		Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("GET %q 状态=%d", p, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("GET %q Content-Type=%q", p, ct)
		}
		if !strings.Contains(rec.Body.String(), "<html") {
			t.Fatalf("GET %q 返回的不是首页", p)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("缺少 nosniff 头")
		}
		if rec.Header().Get("Cache-Control") != "no-store, no-cache, must-revalidate" {
			t.Fatalf("Cache-Control=%q", rec.Header().Get("Cache-Control"))
		}
	}
}

func TestServeAssetsContentType(t *testing.T) {
	cases := map[string]string{
		"/app.js":               "text/javascript; charset=utf-8",
		"/style.css":            "text/css; charset=utf-8",
		"/favicon.svg":          "image/svg+xml",
		"/favicon-32.png":       "image/png",
		"/apple-touch-icon.png": "image/png",
	}
	for p, wantPrefix := range cases {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != 200 {
			t.Fatalf("GET %s 状态=%d", p, rec.Code)
		}
		ct := rec.Header().Get("Content-Type")
		// js 的 MIME 在不同 Go 版本/系统上可能是 text/javascript 或
		// application/javascript，两者都合法；这里只要求「带 charset 且不是 octet-stream」。
		if !strings.HasPrefix(ct, strings.Split(wantPrefix, ";")[0]) {
			t.Fatalf("GET %s Content-Type=%q, 期望前缀 %q", p, ct, wantPrefix)
		}
		if strings.Contains(ct, "text/") && !strings.Contains(ct, "charset=utf-8") {
			t.Fatalf("GET %s 文本类型缺 charset: %q", p, ct)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("GET %s 返回空 body", p)
		}
	}
}

func TestServeUnknown404(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope.js", nil))
	if rec.Code != 404 {
		t.Fatalf("状态=%d, 期望 404", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("404 body 不是 JSON: %s", rec.Body.String())
	}
	if body["ok"] != false || body["error"] != "not found" {
		t.Fatalf("404 body=%v, 期望 {ok:false,error:\"not found\"}", body)
	}
}

func TestServeAPIPrefix404(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/does-not-exist", nil))
	if rec.Code != 404 {
		t.Fatalf("状态=%d, 期望 404", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"] != "unknown api" {
		t.Fatalf("error=%v, 期望 unknown api", body["error"])
	}
}

func TestTraversalBlocked(t *testing.T) {
	for _, p := range []string{
		"/../MIGRATION.md",
		"/../../etc/passwd",
		"/assets/../../go.mod",
		"/..%2fgo.mod",
	} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != 404 {
			t.Fatalf("GET %s 状态=%d, 期望 404（路径穿越必须挡住）", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "module github.com") {
			t.Fatalf("GET %s 读到了仓库文件", p)
		}
	}
}

func TestHeadAndMethodGuard(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/", nil))
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("HEAD 语义不对: code=%d bodylen=%d", rec.Code, rec.Body.Len())
	}
	rec = httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 静态路径状态=%d, 期望 405", rec.Code)
	}
}

// TestNoExternalAssets 心之壁要能装在断网的目标机上：字体、图标、脚本、翅膀
// 任何一项走 CDN，控制台在隔离网里就是白屏或裸字体。这里钉住「全部本地」。
func TestNoExternalAssets(t *testing.T) {
	for _, name := range []string{"index.html", "style.css", "app.js", "tokens.css"} {
		b, err := fs.ReadFile(Files(), name)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", name, err)
		}
		s := string(b)
		for _, bad := range []string{
			"//fonts.google", "googleapis.com", "unpkg.com",
			"jsdelivr.net", "cdnjs.", "//cdn.",
			`<script src="http`, `<link rel="stylesheet" href="http`,
		} {
			if strings.Contains(s, bad) {
				t.Fatalf("%s 引用了外部资源 %q：离线目标机会白屏", name, bad)
			}
		}
	}
}

// TestWingMarkTier：品牌位与登录位走 Mark 档（单色剪影，一层 ::before）。
//
// 2026-12-04 修订：Full 档（三层套色 + color-dodge）是给 ≥320px 首屏的；
// 缩到 96–250px 后套色偏移会把网点蚀刻糊成彩色噪点。所以小尺寸位必须是
// `.wing wing--mark` 单元素，且父容器不许 overflow:hidden（会把 45° 的四角裁平）。
func TestWingMarkTier(t *testing.T) {
	css, err := fs.ReadFile(Files(), "style.css")
	if err != nil {
		t.Fatalf("读取 style.css 失败: %v", err)
	}
	s := string(css)
	if !strings.Contains(s, `url("wing.svg")`) {
		t.Fatal("style.css 没有引用本地 wing.svg（禁止外部/CDN 翅膀）")
	}
	idx := string(IndexHTML())
	if n := strings.Count(idx, `class="wing wing--mark`); n != 2 {
		t.Fatalf("index.html Mark 档标志 %d 处：品牌位一处，登录态一处", n)
	}
	if strings.Contains(idx, "<i></i><i></i><i></i>") {
		t.Fatal("Mark 档不允许三层 <i> 套色层：单色剪影只有 ::before 一层")
	}
	if strings.Count(idx, `class="wing`) != 2 {
		t.Fatal("翅膀每屏至多两处（品牌位 + 登录态），不许在数据区重复")
	}

	brand := cssRule(t, s, ".wing.wing--mark")
	if !strings.Contains(brand, "aspect-ratio: 1") {
		t.Fatal("Mark 容器必须是正方形（aspect-ratio: 1）")
	}
	if !strings.Contains(brand, "overflow: visible") {
		t.Fatal("Mark 容器不许 overflow:hidden：45° 翅膀四角会被裁掉")
	}
	if !strings.Contains(s, `--wing-mask: url("wing.svg")`) {
		t.Fatal("style.css 没有把 --wing-mask 指向本地 wing.svg")
	}
	markBefore := cssRule(t, s, ".wing--mark::before")
	if !strings.Contains(markBefore, "var(--wing-mask)") {
		t.Fatal(".wing--mark::before 没有用 --wing-mask 剪影")
	}
	for _, want := range []string{"width: 47%", "height: 94%", "rotate: 45deg", "mask-mode: luminance"} {
		if !strings.Contains(markBefore, want) {
			t.Fatalf(".wing--mark::before 缺少 %q（比例/45°/luminance mask 是形状的地基）", want)
		}
	}
	if strings.Contains(markBefore, "color-dodge") {
		t.Fatal("Mark 档不许加 color-dodge 套色")
	}

	if got := cssRule(t, s, ".wing--brand"); !strings.Contains(got, "--wing-mark: 112px") {
		t.Fatalf("侧栏品牌位标志应为 112px：%q", got)
	}
	if got := cssRule(t, s, ".wing--brand"); strings.Contains(got, "overflow") || strings.Contains(got, "height:") {
		t.Fatalf("品牌位容器不许写死 height / overflow（裁切来源）：%q", got)
	}
	if got := cssRule(t, s, ".wing--login"); !strings.Contains(got, "--wing-mark: 96px") {
		t.Fatalf("登录位标志应为 96px：%q", got)
	}

	// Full 档纪律：容器按比例撑开，禁止写死 height（写死 = 翅膀被裁成一条）。
	full := cssRule(t, s, ".wing")
	if !strings.Contains(full, "aspect-ratio: 1008.72 / 433.61") {
		t.Fatal("Full 档必须保留 aspect-ratio: 1008.72 / 433.61")
	}
	if strings.Contains(full, "\n  height:") || strings.Contains(full, ";height:") {
		t.Fatalf("Full 档容器禁止写死 height：%q", full)
	}

	// 品牌行的间距与左内边距：标志不贴边、字标不贴标志。
	if got := cssRule(t, s, ".brand"); !strings.Contains(got, "gap: 16px") {
		t.Fatalf("品牌位标志与字标间距必须是 16px：%q", got)
	}
	if got := cssRule(t, s, ".sidebar"); !strings.Contains(got, "padding: 18px 20px 16px") {
		t.Fatalf("侧栏左内边距不足 20px，标志会贴边：%q", got)
	}
}

// cssRule 取出 style.css 里某条规则的声明块（精确匹配选择器 + " {"）。
func cssRule(t *testing.T, css, selector string) string {
	t.Helper()
	start := strings.Index(css, "\n"+selector+" {")
	if start < 0 {
		t.Fatalf("style.css 缺少规则 %s", selector)
	}
	end := strings.IndexByte(css[start:], '}')
	if end < 0 {
		t.Fatalf("规则 %s 没有闭合", selector)
	}
	return css[start : start+end]
}
