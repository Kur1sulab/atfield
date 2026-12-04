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

// TestBrandWordIsLocalNoWing：品牌位是心之壁自己的字标，不再借用 Hermes 的翅膀。
//
// 2026-12-04 修订（DESIGN-LANGUAGE v1.2 §1）：翅膀是 Hermes 的品牌资产，借的只是
// 手法（蚀刻纹理/错版套色偏移/每屏一个彩色焦点）。界面上不得出现翅膀本身，也不得
// 改成剪影、单色、描边等"换皮复用"。这条用例钉住四件事：
//  1. 资源里不得出现 wing.svg / --wing-mask / .wing 组件类 / luminance mask；
//  2. 品牌位（侧栏顶栏 + 登录卡片）必须用 .brand-word，且 data-word 与可见文字一致；
//  3. 套色微偏只能落在字标伪元素上（绿 +1px / 红 -1px，screen 混合）；
//  4. embed 清单里不再有 wing.svg —— 文件删了，清单留着会让人再拷回来。
func TestBrandWordIsLocalNoWing(t *testing.T) {
	for _, name := range []string{"index.html", "style.css", "tokens.css", "app.js"} {
		b, err := fs.ReadFile(Files(), name)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", name, err)
		}
		s := string(b)
		for _, banned := range []string{
			"wing.svg", "--wing-mask", `class="wing`, "mask-mode", "catalog-wing",
		} {
			if strings.Contains(s, banned) {
				t.Fatalf("%s 仍出现 %q：翅膀图形（含剪影/描边改写）是 Hermes 的品牌资产，界面不得出现", name, banned)
			}
		}
	}

	for _, p := range List() {
		if strings.Contains(p, "wing") {
			t.Fatalf("embed 里还有 %s：翅膀文件已删，不能留在发布清单", p)
		}
	}

	idx := string(IndexHTML())
	if n := strings.Count(idx, `class="brand-word`); n != 2 {
		t.Fatalf("index.html .brand-word %d 处：侧栏品牌位一处，登录卡片一处", n)
	}
	if n := strings.Count(idx, `data-word="心之壁"`); n != 2 {
		t.Fatalf("index.html data-word=\"心之壁\" %d 处：套色伪元素靠它复制字标", n)
	}
	if n := strings.Count(idx, ">心之壁</span>"); n != 2 {
		t.Fatalf("index.html 可见字标 %d 处：字标必须是真的文本（可选中、可读屏），不是背景图", n)
	}
	if strings.Contains(idx, "<i></i><i></i><i></i>") {
		t.Fatal("index.html 仍有三层 <i> 套色层：翅膀结构必须清干净")
	}

	css, err := fs.ReadFile(Files(), "style.css")
	if err != nil {
		t.Fatalf("读取 style.css 失败: %v", err)
	}
	s := string(css)
	word := cssRule(t, s, ".brand-word")
	if !strings.Contains(word, "position: relative") {
		t.Fatalf(".brand-word 必须是伪元素的定位上下文：%q", word)
	}
	for _, want := range []string{"attr(data-word)", "mix-blend-mode: screen", "opacity: .18", "var(--brand-shift"} {
		if !strings.Contains(s, want) {
			t.Fatalf("缺少 %q：套色微偏要靠伪元素复制字标 + screen 低透明度", want)
		}
	}
	if !strings.Contains(s, "color: var(--fringe-green)") || !strings.Contains(s, "color: var(--fringe-red)") {
		t.Fatal("套色微偏必须落在 --fringe-green / --fringe-red 两层上")
	}
	if got := cssRule(t, s, ".brand-word--zh"); !strings.Contains(got, "letter-spacing: 0") {
		t.Fatalf("中文字标不加字距（字距一拉就散）：%q", got)
	}
	rule := cssRule(t, s, ".brand-rule")
	if !strings.Contains(rule, "height: 1px") {
		t.Fatalf(".brand-rule 必须是 1px 短线：%q", rule)
	}
	if !strings.Contains(s, "box-shadow: 1px 0 0 rgba(121, 242, 0, .55)") {
		t.Fatal(".brand-rule 缺少绿/红极细偏：字标下的线是套色的一部分")
	}

	// 品牌区留白：侧栏左内边距保证字标不贴边。
	if got := cssRule(t, s, ".sidebar"); !strings.Contains(got, "padding: 18px 20px 16px") {
		t.Fatalf("侧栏左内边距不足 20px，字标会贴边：%q", got)
	}
}

func TestLightPaperThemeContract(t *testing.T) {
	const light = `:root[data-theme="light"]`
	tokensBytes, err := fs.ReadFile(Files(), "tokens.css")
	if err != nil {
		t.Fatalf("读取 tokens.css 失败: %v", err)
	}
	paper := cssRule(t, string(tokensBytes), light)
	for _, want := range []string{
		"color-scheme: light",
		"--surface-0: #f6f4ef",
		"--surface-1: #f6f4ef",
		"--surface-2: #fbfaf7",
		"--ink: #12141a",
		"--ink-2: #4a4f58",
		"--ink-3: #626870",
		"--line: rgba(18, 20, 26, .16)",
		"--line-strong: rgba(18, 20, 26, .32)",
		"--wing-blue: #1e05e6",
	} {
		if !strings.Contains(paper, want) {
			t.Fatalf("tokens.css 缺少浅色纸本契约 %q", want)
		}
	}
	if n := strings.Count(paper, "stroke='%2312141a' stroke-opacity='.07'"); n != 2 {
		t.Fatalf("横、竖刻线都须用 7%% 黑墨，找到 %d 种", n)
	}

	cssBytes, err := fs.ReadFile(Files(), "style.css")
	if err != nil {
		t.Fatalf("读取 style.css 失败: %v", err)
	}
	css := string(cssBytes)
	for _, rule := range []struct {
		selector string
		wants    []string
	}{
		{" .brand-word::after", []string{"mix-blend-mode: multiply", "opacity: .22"}},
		{" .brand-rule::before", []string{"box-shadow: none"}},
		{" .topbar::after", []string{"content: none"}},
	} {
		block := cssRule(t, css, light+rule.selector)
		for _, want := range rule.wants {
			if !strings.Contains(block, want) {
				t.Fatalf("%s 缺少浅色纸本契约 %q", rule.selector, want)
			}
		}
	}
	if picker := cssRule(t, css, ".theme-picker button"); !strings.Contains(picker, "border: 1px solid var(--line)") {
		t.Fatal("主题开关须用 1px 纸墨线")
	}

	idx := string(IndexHTML())
	for _, want := range []string{
		`id="theme-picker"`,
		`data-theme="dark" aria-label="深色主题" aria-pressed="true"`,
		`data-theme="light" aria-label="浅色主题" aria-pressed="false"`,
		`localStorage.getItem('atfield.theme')`,
	} {
		if !strings.Contains(idx, want) {
			t.Fatalf("主题开关缺少 %q", want)
		}
	}

	if strings.Contains(css, "linear-gradient") || strings.Contains(css, "radial-gradient") || strings.Contains(css, "text-shadow") {
		t.Fatal("纸本样式不得引入渐变或文字阴影")
	}
	appBytes, err := fs.ReadFile(Files(), "app.js")
	if err != nil {
		t.Fatalf("读取 app.js 失败: %v", err)
	}
	app := string(appBytes)
	for _, want := range []string{"localStorage.setItem('atfield.theme', selected)", "let theme = 'dark';"} {
		if !strings.Contains(app, want) {
			t.Fatalf("主题持久化缺少 %q", want)
		}
	}
}

// cssRule 取出某条规则的声明块（精确匹配选择器 + " {").
func cssRule(t *testing.T, css, selector string) string {
	t.Helper()
	start := strings.Index(css, "\n"+selector+" {")
	if start < 0 {
		t.Fatalf("缺少 CSS 规则 %s", selector)
	}
	end := strings.IndexByte(css[start:], '}')
	if end < 0 {
		t.Fatalf("规则 %s 没有闭合", selector)
	}
	return css[start : start+end]
}
