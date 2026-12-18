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
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// wantFiles 前端发布清单。少一个都会让控制台某块功能白屏，所以逐个钉住。
var wantFiles = []string{
	"app.js",
	"apple-touch-icon.png",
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
	for _, want := range []string{"<html", "app.js", "style.css", "tokens.css"} {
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

// TestNoWingOrArtexVisualBridge：Apple Glass 是唯一视觉语言。Wing/artex 的
// 资源、变量、套色偏移、刻线纹理、旧纸本变量和桥接文件都已被取代，必须整层移除。
// 品牌位只允许产品自己的文本字标：心之壁 / AT FIELD。
// 反向断言覆盖全部嵌入文本与资源名，不挑几个文件。
func TestNoWingOrArtexVisualBridge(t *testing.T) {
	banned := []string{
		"wing.svg", "--wing-", ".wing", `class="wing`, "wing-mask", "catalog-wing", "mask-mode",
		"artex", "brand-rule", "brand-shift", "data-word", "fringe-green", "fringe-red",
		"etch-h", "etch-v", "--etch-", "linear-gradient", "radial-gradient", "text-shadow",
		"--blue-mass", "--overprint", "--green-ink", "--red-ink", "--paper",
		"blue-mass", "overprint", "green-ink", "red-ink",
		// 旧 Wing / artex / 纸本 token 名：当前 grep=0，仍纳入回归门禁，
		// 防止旧样式被整段拷回来。
		"--ink", "--ink-2", "--ink-3", "--line", "--line-strong",
		"--surface-1", "--surface-2", "--r-1", "--r-2", "--hair",
		"--on-blue", "--selection",
	}
	checkedText := 0
	for _, p := range List() {
		lowerName := strings.ToLower(p)
		for _, badName := range []string{"wing", "artex", "blue-mass", "overprint", "green-ink", "red-ink", "paper"} {
			if strings.Contains(lowerName, badName) {
				t.Fatalf("embed 清单里仍有被取代的视觉资源 %s（命中 %q）", p, badName)
			}
		}
		b, err := fs.ReadFile(Files(), p)
		if err != nil {
			t.Fatalf("读取嵌入资源 %s 失败: %v", p, err)
		}
		if !utf8.Valid(b) {
			continue // png 等二进制资源只查资源名
		}
		checkedText++
		lower := strings.ToLower(string(b))
		for _, token := range banned {
			if strings.Contains(lower, token) {
				t.Fatalf("%s 仍出现被取代的 Wing/artex/旧纸本视觉资产或规则 %q", p, token)
			}
		}
	}
	if checkedText < 5 {
		t.Fatalf("只扫描了 %d 个嵌入文本资源，反向断言覆盖不足", checkedText)
	}

	idx := string(IndexHTML())
	for _, want := range []string{
		`class="brand-word"`, ">心之壁<", "AT FIELD",
	} {
		if !strings.Contains(idx, want) {
			t.Fatalf("index.html 品牌位缺少文本字标 %q", want)
		}
	}
	if strings.Contains(idx, "data-word") || strings.Contains(idx, "brand-rule") {
		t.Fatal("index.html 仍保留 Wing 套色字标结构")
	}
	if strings.Contains(idx, "<i></i><i></i><i></i>") {
		t.Fatal("index.html 仍有三层 <i> 套色层：Wing 结构必须清干净")
	}

	// 侧栏品牌与登录卡的文本字标各一处。
	if n := strings.Count(idx, `class="brand-word`); n != 2 {
		t.Fatalf("index.html .brand-word %d 处：侧栏品牌位一处，登录卡片一处", n)
	}
	if n := strings.Count(idx, ">心之壁</span>"); n != 2 {
		t.Fatalf("index.html 可见文本字标 %d 处：字标必须是真文本（可选中、可读屏）", n)
	}
	if strings.Contains(idx, "翅膀") {
		t.Fatal("index.html 仍出现翅膀品牌文案")
	}
}

// TestAppleGlassTokensThemesAndFirstFrame 固定 R6 token 表、dark 默认、独立
// localStorage key、首帧脚本、真实 blur(20px)、16px 面板与纯底无渐变。
func TestAppleGlassTokensThemesAndFirstFrame(t *testing.T) {
	tokensBytes, err := fs.ReadFile(Files(), "tokens.css")
	if err != nil {
		t.Fatalf("读取 tokens.css 失败: %v", err)
	}
	tokens := string(tokensBytes)
	dark := cssRule(t, tokens, ":root")
	for _, want := range []string{
		"--glass-bg: #0E1116;",
		"--glass-panel: rgba(24,28,36,.90);",
		"--glass-panel-strong: rgba(31,36,46,.96);",
		"--glass-panel-solid: #1A1F29;",
		"--glass-line: rgba(242,244,248,.16);",
		"--glass-line-strong: rgba(242,244,248,.30);",
		"--glass-text: #F2F4F8;",
		"--glass-muted: #B4BCC8;",
		"--glass-faint: #9AA3B2;",
		"--glass-accent: #5AA9FF;",
		"--glass-accent-hover: #8BC4FF;",
		"--glass-accent-ink: #0E1116;",
		"--glass-inverse-text: #FFFFFF;",
		"--glass-blur: 12px;",
		"--glass-radius-panel: 16px;",
		"--glass-radius-control: 10px;",
		"--glass-radius-tag: 8px;",
		"--glass-ok:",
		"--glass-warn:",
		"--glass-danger:",
		// 可见密度收紧：减少大留白，正文仍是 14px/1.6。
		"--sidebar-width: 224px;",
		"--content-max: 1440px;",
		"--detail-width: 380px;",
		"--gutter-side: 22px;",
		"--topbar-h: 52px;",
		"--pad-tight: 12px;",
		"--pad: 16px;",
		"--row: 30px;",
		"--row-head: 26px;",
	} {
		if !strings.Contains(dark, want) {
			t.Fatalf("tokens.css dark 缺少 Apple Glass token %q", want)
		}
	}

	light := cssRule(t, tokens, `:root[data-theme="light"]`)
	for _, want := range []string{
		"color-scheme: light",
		"--glass-bg: #F6F7F9;",
		"--glass-panel: rgba(255,255,255,.86);",
		"--glass-panel-strong: rgba(255,255,255,.95);",
		"--glass-panel-solid: #FFFFFF;",
		"--glass-line: rgba(17,24,39,.18);",
		"--glass-line-strong: rgba(17,24,39,.34);",
		"--glass-text: #111827;",
		"--glass-muted: #3F4A5A;",
		"--glass-faint: #55606E;",
		"--glass-accent: #0B5CCC;",
		"--glass-accent-hover: #08479D;",
		"--glass-accent-ink: #FFFFFF;",
		"--glass-inverse-text: #FFFFFF;",
		"--glass-ok: #1A7F37;",
		"--glass-warn: #8A6100;",
		"--glass-danger: #B42318;",
	} {
		if !strings.Contains(light, want) {
			t.Fatalf("tokens.css light 缺少 R6 固定值 %q", want)
		}
	}

	cssBytes, err := fs.ReadFile(Files(), "style.css")
	if err != nil {
		t.Fatalf("读取 style.css 失败: %v", err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		"var(--glass-panel)",
		"var(--glass-line)",
		"var(--glass-text)",
		"var(--glass-radius-panel)",
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("style.css 缺少 Apple Glass 实现 %q", want)
		}
	}
	for _, banned := range []string{"linear-gradient", "radial-gradient", "text-shadow"} {
		if strings.Contains(css, banned) {
			t.Fatalf("style.css 不得含渐变/文字阴影 %q（纯底无渐变）", banned)
		}
	}

	idx := string(IndexHTML())
	scriptAt := strings.Index(idx, "localStorage.getItem('atfield.glass.theme')")
	linkAt := strings.Index(idx, `rel="stylesheet" href="tokens.css"`)
	if scriptAt < 0 || linkAt < 0 || scriptAt > linkAt {
		t.Fatal("首帧主题脚本必须在样式表之前，且读取独立 key atfield.glass.theme")
	}
	for _, want := range []string{
		`<html lang="zh-CN" data-theme="dark">`,
		"var theme = 'dark';",
		`id="theme-picker"`,
		`data-theme="dark" aria-label="深色主题" aria-pressed="true"`,
		`data-theme="light" aria-label="浅色主题" aria-pressed="false"`,
	} {
		if !strings.Contains(idx, want) {
			t.Fatalf("index.html 缺少深色默认/首帧主题契约 %q", want)
		}
	}

	appBytes, err := fs.ReadFile(Files(), "app.js")
	if err != nil {
		t.Fatalf("读取 app.js 失败: %v", err)
	}
	app := string(appBytes)
	for _, want := range []string{
		"localStorage.setItem('atfield.glass.theme', selected)",
		"localStorage.getItem('atfield.glass.theme')",
		"let theme = 'dark';",
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("主题持久化缺少独立 key/dark 默认 %q", want)
		}
	}
	// 盲区问询必须来自 /api/answer 的 card.blindspot_inquiries，逐字段渲染。
	for _, want := range []string{
		"card.blindspot_inquiries", "data-blindspot-inquiry",
		`<details class="inquiry-item"`, "renderInquiryList(inquiries)",
		"inquiry.reason", "inquiry.impact", "inquiry.next_probe", "inquiry.evidence_state",
		"CardUI.inquiryLabel", "CardUI.evidenceStateLabel",
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("app.js 缺少 BlindspotInquiry 渲染接线 %q", want)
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

// TestPanelRulesUseGlassBlurToken：blur 必须来自 tokens.css 的 --glass-blur，
// 并且要真正落在面板/浮层规则的 backdrop-filter 声明里。测试按规则解析，
// 注释里写什么都不算（旧版本只有注释写着 blur(20px)）。
func TestPanelRulesUseGlassBlurToken(t *testing.T) {
	tokens := readAsset(t, "tokens.css")
	root := cssRuleFor(t, tokens, ":root")
	if got := root["--glass-blur"]; got != "12px" {
		t.Fatalf("tokens.css --glass-blur = %q，期望 12px（克制玻璃感、避免强模糊）", got)
	}
	css := readAsset(t, "style.css")
	for _, literal := range []string{"blur(20px)", "blur(12px)"} {
		if strings.Contains(css, literal) {
			t.Fatalf("style.css 仍出现写死的 %s：面板必须用 var(--glass-blur)", literal)
		}
	}
	for _, selector := range []string{
		".answer-card", ".panel", ".state-panel", ".receipt-head", ".filter-bar", ".barrier-map",
		".sidebar", ".topbar", ".detail-drawer", ".login-card", ".toast-message",
	} {
		decls := cssRuleFor(t, css, selector)
		for _, prop := range []string{"backdrop-filter", "-webkit-backdrop-filter"} {
			if got := decls[prop]; got != "blur(var(--glass-blur))" {
				t.Fatalf("%s 的 %s = %q，期望 blur(var(--glass-blur))", selector, prop, got)
			}
		}
	}
}

// TestGlassContrastComputed 真实解析 tokens + 规则并计算 WCAG 相对亮度对比度。
// dark 的 accent #5AA9FF 上当白字只有 2.46:1；主按钮/跳转链接必须用
// --glass-accent-ink（dark #0B0D12 / light #FFFFFF），hover 也要独立计算。
//
// 文本色不能只在不透明 fallback（--glass-panel-solid）上算：实际界面里
// 小字落在半透明玻璃叠层上——--glass-panel-strong 铺在 --glass-bg 上，
// 以及铺在 --glass-line 网格底（provenance-strip / wall-strip 的 1px
// gap）上。叠层合成后背景更亮，dark --glass-faint 曾因此掉到 4.19:1。
func TestGlassContrastComputed(t *testing.T) {
	tokens := readAsset(t, "tokens.css")
	css := readAsset(t, "style.css")
	themes := []struct {
		name     string
		selector string
	}{
		{"dark", ":root"},
		{"light", `:root[data-theme="light"]`},
	}
	for _, theme := range themes {
		vars := cssRuleFor(t, tokens, theme.selector)
		canvas := resolveCSSColor(t, vars, vars["--glass-bg"], rgba{})
		solid := resolveCSSColor(t, vars, vars["--glass-panel-solid"], canvas)
		panel := resolveCSSColor(t, vars, vars["--glass-panel"], canvas)
		panelStrong := resolveCSSColor(t, vars, vars["--glass-panel-strong"], canvas)
		lineOnCanvas := resolveCSSColor(t, vars, vars["--glass-line"], canvas)
		panelStrongOnPanel := resolveCSSColor(t, vars, vars["--glass-panel-strong"], panel)
		panelStrongOnLine := resolveCSSColor(t, vars, vars["--glass-panel-strong"], lineOnCanvas)

		// 真实叠层：不透明 fallback、panel、panel-strong（直接压 bg、
		// 压 panel、压 glass-line 网格底）。
		surfaces := []struct {
			name string
			bg   rgba
		}{
			{"--glass-panel-solid", solid},
			{"--glass-panel/--glass-bg", panel},
			{"--glass-panel-strong/--glass-bg", panelStrong},
			{"--glass-panel-strong/--glass-panel/--glass-bg", panelStrongOnPanel},
			{"--glass-panel-strong/--glass-line/--glass-bg", panelStrongOnLine},
		}
		// 正文/小字语义色：每一个真实叠层都要 >= 4.5:1。
		for _, token := range []string{"--glass-text", "--glass-muted", "--glass-faint", "--glass-ok", "--glass-warn", "--glass-danger"} {
			fg := resolveCSSColor(t, vars, "var("+token+")", canvas)
			for _, s := range surfaces {
				ratio := contrastRatio(fg, s.bg)
				if ratio < 4.5 {
					t.Fatalf("%s %s 在 %s 上对比度 %.2f:1 < 4.5:1", theme.name, token, s.name, ratio)
				}
				t.Logf("%s %s vs %s = %.2f:1", theme.name, token, s.name, ratio)
			}
		}
		for _, c := range []struct {
			normal string
			hover  string
		}{
			{".button.primary", ".button.primary:hover"},
			{".skip-link", ".skip-link:hover"},
		} {
			normal := cssRuleFor(t, css, c.normal)
			hover := cssRuleFor(t, css, c.hover)
			fgRaw, ok := normal["color"]
			if !ok {
				t.Fatalf("%s 缺少 color 声明", c.normal)
			}
			bgRaw, ok := normal["background"]
			if !ok {
				t.Fatalf("%s 缺少 background 声明", c.normal)
			}
			hoverFgRaw := hover["color"]
			if hoverFgRaw == "" {
				hoverFgRaw = fgRaw
			}
			hoverBgRaw := hover["background"]
			if hoverBgRaw == "" {
				t.Fatalf("%s 缺少 background 声明（hover 必须可计算）", c.hover)
			}
			for _, state := range []struct {
				label string
				fgRaw string
				bgRaw string
			}{
				{"normal", fgRaw, bgRaw},
				{"hover", hoverFgRaw, hoverBgRaw},
			} {
				fg := resolveCSSColor(t, vars, state.fgRaw, solid)
				bg := resolveCSSColor(t, vars, state.bgRaw, solid)
				ratio := contrastRatio(fg, bg)
				if ratio < 4.5 {
					t.Fatalf("%s %s %s 对比度 %.2f:1 < 4.5:1（fg=%s bg=%s）",
						theme.name, c.normal, state.label, ratio, state.fgRaw, state.bgRaw)
				}
				t.Logf("%s %s %s fg=%s bg=%s = %.2f:1", theme.name, c.normal, state.label, state.fgRaw, state.bgRaw, ratio)
			}
		}
	}
}

// TestReadabilityComposedContrast：答复卡 / 盲区问询 / 证据列表的正文与元信息
// 颜色来自 CSS 规则本身（不是只查 token 字面值），按 tokens.css 的半透明面板
// 在 dark / light 两档真实叠层（panel 压 bg、panel-strong 压 panel/line 网格）
// 上计算 WCAG 对比度，全部 >= 4.5:1。
func TestReadabilityComposedContrast(t *testing.T) {
	tokens := readAsset(t, "tokens.css")
	css := readAsset(t, "style.css")
	themes := []struct {
		name     string
		selector string
	}{
		{"dark", ":root"},
		{"light", `:root[data-theme="light"]`},
	}
	type check struct{ selector, surface string }
	checks := []check{
		{".answer-card h2", "panel"},
		{".answer-card p", "panel"},
		{".answer-meta", "panel"},
		{".answer-meta > span code", "panel"},
		{".section-heading p:last-child", "canvas"},
		{".eyebrow", "panel"},
		{".eyebrow", "canvas"},
		{".panel h2", "panel"},
		{".evidence-label", "panel"},
		{".evidence-summary", "panel"},
		{".evidence-summary", "panelStrongOnPanel"},
		{".evidence-meta", "panel"},
		{".evidence-source", "panel"},
		{".evidence-mono", "panel"},
		{".raw-record", "panelStrongOnPanel"},
		{".inquiry-item > summary", "panel"},
		{".inquiry-reason", "panel"},
		{".inquiry-state", "panelStrongOnPanel"},
		{".inquiry-field", "panel"},
		{".inquiry-field span", "panel"},
		{".blindspot-row strong", "panel"},
		{".blindspot-row p", "panel"},
		{".state-panel p", "panel"},
		{".muted-copy", "panel"},
		{".muted-copy", "canvas"},
		{".next-steps", "panel"},
		{".wall-node small", "panelStrongOnPanel"},
		{".wall-row p", "panel"},
		{".receipt-meta dt", "panel"},
		{".receipt-meta dd", "panel"},
		{".selftest-mode", "panel"},
		{".toast-message", "panelStrong"},
		{".login-note", "panelStrong"},
	}
	for _, theme := range themes {
		vars := cssRuleFor(t, tokens, theme.selector)
		canvas := resolveCSSColor(t, vars, vars["--glass-bg"], rgba{})
		panel := resolveCSSColor(t, vars, vars["--glass-panel"], canvas)
		lineOnCanvas := resolveCSSColor(t, vars, vars["--glass-line"], canvas)
		surfaces := map[string]rgba{
			"canvas":             canvas,
			"panel":              panel,
			"panelStrong":        resolveCSSColor(t, vars, vars["--glass-panel-strong"], canvas),
			"panelStrongOnPanel": resolveCSSColor(t, vars, vars["--glass-panel-strong"], panel),
			"panelStrongOnLine":  resolveCSSColor(t, vars, vars["--glass-panel-strong"], lineOnCanvas),
		}
		for _, c := range checks {
			decls := cssRuleFor(t, css, c.selector)
			raw, ok := decls["color"]
			if !ok {
				t.Fatalf("%s %s 缺少 color 声明", theme.name, c.selector)
			}
			bg := surfaces[c.surface]
			fg := resolveCSSColor(t, vars, raw, bg)
			ratio := contrastRatio(fg, bg)
			if ratio < 4.5 {
				t.Fatalf("%s %s 在 %s 上对比度 %.2f:1 < 4.5:1（color=%s）",
					theme.name, c.selector, c.surface, ratio, raw)
			}
			t.Logf("%s %s on %s = %.2f:1", theme.name, c.selector, c.surface, ratio)
		}
		for _, token := range []string{"--glass-ok", "--glass-warn", "--glass-danger", "--glass-accent"} {
			fg := resolveCSSColor(t, vars, "var("+token+")", canvas)
			for name, bg := range surfaces {
				if ratio := contrastRatio(fg, bg); ratio < 4.5 {
					t.Fatalf("%s %s 在 %s 上对比度 %.2f:1 < 4.5:1", theme.name, token, name, ratio)
				}
			}
		}
	}
}

// TestReadableTypeScale：正文 14px / 行高 1.6，关键正文块 >= 13px 且显式行高
// >= 1.5；全样式表不得再出现 < 11px 的小字。
func TestReadableTypeScale(t *testing.T) {
	css := readAsset(t, "style.css")
	body := cssRuleFor(t, css, "body")
	if got := body["font"]; !strings.Contains(got, "14px/1.6") {
		t.Fatalf("body font=%q，期望 14px/1.6", got)
	}
	for _, m := range regexp.MustCompile(`font-size:\s*([0-9]+)px`).FindAllStringSubmatch(css, -1) {
		size, err := strconv.ParseFloat(m[1], 64)
		if err != nil || size < 11 {
			t.Fatalf("style.css 出现 %spx 字号：低于 11px 可读性下限", m[1])
		}
	}
	minimums := []struct {
		selector string
		minPx    float64
	}{
		{".answer-card p", 14},
		{".evidence-summary", 13},
		{".inquiry-field", 13},
		{".blindspot-row p", 13},
		{".muted-copy", 13},
		{".state-panel p", 13},
	}
	for _, m := range minimums {
		decls := cssRuleFor(t, css, m.selector)
		raw := decls["font-size"]
		if !strings.HasSuffix(raw, "px") {
			t.Fatalf("%s font-size=%q 不是可核对的 px 值", m.selector, raw)
		}
		size, err := strconv.ParseFloat(strings.TrimSuffix(raw, "px"), 64)
		if err != nil || size < m.minPx {
			t.Fatalf("%s font-size=%q 小于 %.0fpx", m.selector, raw, m.minPx)
		}
		lhRaw := decls["line-height"]
		lh, err := strconv.ParseFloat(lhRaw, 64)
		if err != nil || lh < 1.5 {
			t.Fatalf("%s line-height=%q 低于 1.5（正文行高不可压缩）", m.selector, lhRaw)
		}
	}
}

// TestDenseCardWrapping：答复卡里的密集证据行 / 盲区问询在窄卡片里换行而不是
// 横向溢出；固定像素列与 nowrap 元信息会把长路径、长来源挤出卡片。
func TestDenseCardWrapping(t *testing.T) {
	css := readAsset(t, "style.css")
	line := cssRuleFor(t, css, ".evidence-line")
	if strings.Contains(line["grid-template-columns"], "minmax(320px") {
		t.Fatalf(".evidence-line 仍有固定 320px 列：窄卡片会横向溢出 (%q)", line["grid-template-columns"])
	}
	if strings.Count(line["grid-template-columns"], "minmax(0,") < 2 {
		t.Fatalf(".evidence-line grid-template-columns=%q 必须两列都允许收缩", line["grid-template-columns"])
	}
	checks := []struct{ selector, prop, want string }{
		{".evidence-main", "min-width", "0"},
		{".evidence-label", "overflow-wrap", "anywhere"},
		{".evidence-summary", "overflow-wrap", "anywhere"},
		{".evidence-meta", "flex-wrap", "wrap"},
		{".evidence-meta", "min-width", "0"},
		{".evidence-source", "min-width", "0"},
		{".answer-card", "flex-wrap", "wrap"},
		{".answer-card > div:first-child", "min-width", "0"},
		{".answer-meta", "min-width", "0"},
		{".inquiry-item > summary", "flex-wrap", "wrap"},
		{".inquiry-title", "min-width", "0"},
		{".inquiry-reason", "overflow-wrap", "anywhere"},
		{".inquiry-state", "max-width", "100%"},
		{".inquiry-state", "flex-wrap", "wrap"},
		{".receipt-meta div", "grid-template-columns", "minmax(0, 1fr)"},
	}
	for _, c := range checks {
		got := cssRuleFor(t, css, c.selector)[c.prop]
		if !strings.Contains(got, c.want) {
			t.Fatalf("%s %s=%q，期望包含 %q", c.selector, c.prop, got, c.want)
		}
	}
	app := readAsset(t, "app.js")
	for _, want := range []string{
		`class="inquiry-title"`, `class="evidence-summary"`, `title="证据来源：`,
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("app.js 缺少密集卡片换行/来源提示结构 %q", want)
		}
	}
}

// TestBlindspotStateVisibleTextAndNonColorCues：zero-signal / permission /
// timeout / missing 四种状态必须在界面上有可见中文文案与独立几何符号/边框样式，
// 不能只靠颜色（或仅仅一个英文枚举值）区分。
func TestBlindspotStateVisibleTextAndNonColorCues(t *testing.T) {
	app := readAsset(t, "app.js")
	css := readAsset(t, "style.css")
	for _, want := range []string{
		"zero_signal: '零信号（不是守住）'",
		"blocked: '被权限阻断'",
		"missing: '没有采集覆盖'",
		"timed_out: '采集超时'",
		"permission_denied: '权限不足'",
		"collection_missing: '采集缺失'",
		"timeout: '采集超时'",
		"unchanged: '窗口无变化'",
		"evidenceStateSymbol",
		"inquirySymbol",
		"blocked: '⊘'",
		"missing: '∅'",
		"timed_out: '◷'",
		"zero_signal: '○'",
		"permission_denied: '⊘'",
		"collection_missing: '∅'",
		"timeout: '◷'",
		"unchanged: '◌'",
		"CardUI.evidenceStateLabel[state]",
		"CardUI.evidenceStateSymbol[state]",
		"CardUI.inquiryLabel[reason]",
		"CardUI.inquirySymbol[reason]",
		`data-state="${esc(state)}"`,
		`${esc(stateSymbol)} ${esc(stateLabel)}`,
	} {
		if !strings.Contains(app, want) {
			t.Fatalf("app.js 缺少盲区状态可见文本/非颜色符号 %q", want)
		}
	}
	styles := map[string]string{}
	symbols := map[string]string{}
	for _, state := range []string{"blocked", "missing", "timed_out", "zero_signal"} {
		sel := `.inquiry-state[data-state="` + state + `"]`
		decls := cssRuleFor(t, css, sel)
		style := decls["border-style"]
		if style == "" {
			t.Fatalf("%s 缺少非颜色 border-style 区分", sel)
		}
		styles[state] = style
		sym := cssRuleFor(t, css, sel+" .state-symbol")
		shape := strings.Join([]string{sym["border-style"], sym["border-radius"], sym["transform"], sym["border-width"]}, "|")
		if shape == "|||" {
			t.Fatalf("%s .state-symbol 没有独立几何表达", sel)
		}
		if prior, ok := symbols[shape]; ok {
			t.Fatalf("%s 与 %s 的符号形状完全相同 (%s)：状态不能只靠颜色区分", state, prior, shape)
		}
		symbols[shape] = state
	}
	seen := map[string]string{}
	for state, style := range styles {
		if prior, ok := seen[style]; ok {
			t.Fatalf("%s 与 %s 的边框样式相同 (%q)：状态不能只靠颜色区分", state, prior, style)
		}
		seen[style] = state
	}
	warning := cssRuleFor(t, css, `.state-badge[data-state="warning"] .state-symbol`)
	unknown := cssRuleFor(t, css, `.state-badge[data-state="unknown"] .state-symbol`)
	if warning["border-style"] == unknown["border-style"] {
		t.Fatalf("warning 与 unknown 状态符号仍只靠颜色区分 (border-style=%q)", warning["border-style"])
	}
	broken := cssRuleFor(t, css, `.state-badge[data-state="broken"] .state-symbol`)
	confirmed := cssRuleFor(t, css, `.state-badge[data-state="confirmed"] .state-symbol`)
	if broken["border-radius"] == confirmed["border-radius"] && broken["border-style"] == confirmed["border-style"] {
		t.Fatalf("broken 与 confirmed 状态符号形状相同: %v / %v", broken, confirmed)
	}
}

// TestRestrainedDecoration：克制装饰面——不再生成八角刻线底图 / 面板标题前的
// 装饰短线，面板保持高不透明度（不是强烈黑玻璃）。
func TestRestrainedDecoration(t *testing.T) {
	css := readAsset(t, "style.css")
	app := readAsset(t, "app.js")
	for _, banned := range []string{"octagon", ".panel h2::before"} {
		if strings.Contains(css, banned) {
			t.Fatalf("style.css 仍有装饰性结构 %q（restrained readability pass 应移除）", banned)
		}
	}
	if strings.Contains(app, "octagon") {
		t.Fatal("app.js 仍生成 octagon 装饰结构")
	}
}

func readAsset(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(Files(), name)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return string(b)
}

func stripCSSComments(css string) string {
	var b strings.Builder
	for i := 0; i < len(css); {
		if i+1 < len(css) && css[i] == '/' && css[i+1] == '*' {
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				break
			}
			i += 2 + end + 2
			continue
		}
		b.WriteByte(css[i])
		i++
	}
	return b.String()
}

type cssBlock struct{ selector, body string }

// topLevelCSSBlocks 扫顶层规则块；@media/@supports 等嵌套块整体跳过。
func topLevelCSSBlocks(css string) []cssBlock {
	css = stripCSSComments(css)
	var out []cssBlock
	start := 0
	for i := 0; i < len(css); i++ {
		if css[i] != '{' {
			continue
		}
		header := strings.TrimSpace(css[start:i])
		depth := 1
		j := i + 1
		for j < len(css) && depth > 0 {
			switch css[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
			j++
		}
		if depth != 0 {
			break
		}
		if !strings.HasPrefix(header, "@") {
			out = append(out, cssBlock{selector: header, body: css[i+1 : j-1]})
		}
		i = j - 1
		start = j
	}
	return out
}

// cssRuleFor 返回包含指定选择器的所有顶层规则声明（按出现顺序覆盖合并）。
func cssRuleFor(t *testing.T, css, selector string) map[string]string {
	t.Helper()
	merged := map[string]string{}
	found := false
	for _, block := range topLevelCSSBlocks(css) {
		matched := false
		for _, sel := range strings.Split(block.selector, ",") {
			if strings.TrimSpace(sel) == selector {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		found = true
		for _, part := range strings.Split(block.body, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			idx := strings.Index(part, ":")
			if idx <= 0 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(part[:idx]))
			merged[key] = strings.TrimSpace(part[idx+1:])
		}
	}
	if !found {
		t.Fatalf("缺少 CSS 规则 %s", selector)
	}
	return merged
}

type rgba struct{ r, g, b, a float64 }

func resolveCSSColor(t *testing.T, vars map[string]string, raw string, base rgba) rgba {
	t.Helper()
	v := strings.TrimSpace(raw)
	seen := map[string]bool{}
	for strings.HasPrefix(v, "var(") && strings.HasSuffix(v, ")") {
		name := strings.TrimSpace(v[4 : len(v)-1])
		if seen[name] {
			t.Fatalf("CSS 变量循环引用 %s", name)
		}
		seen[name] = true
		next, ok := vars[name]
		if !ok {
			t.Fatalf("CSS 变量 %s 未定义（引用自 %q）", name, raw)
		}
		v = strings.TrimSpace(next)
	}
	if strings.HasPrefix(v, "#") && len(v) == 7 {
		n, err := strconv.ParseUint(v[1:], 16, 32)
		if err != nil {
			t.Fatalf("非法 hex 颜色 %q: %v", v, err)
		}
		return rgba{float64((n >> 16) & 0xff), float64((n >> 8) & 0xff), float64(n & 0xff), 1}
	}
	if strings.HasPrefix(v, "rgb(") || strings.HasPrefix(v, "rgba(") {
		inner := v[strings.IndexByte(v, '(')+1 : len(v)-1]
		parts := strings.Split(inner, ",")
		if len(parts) != 3 && len(parts) != 4 {
			t.Fatalf("无法解析颜色 %q", v)
		}
		vals := make([]float64, 4)
		vals[3] = 1
		for i, part := range parts {
			f, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
			if err != nil {
				t.Fatalf("无法解析颜色 %q: %v", v, err)
			}
			vals[i] = f
		}
		c := rgba{vals[0], vals[1], vals[2], vals[3]}
		if c.a < 1 {
			return c.over(base)
		}
		return c
	}
	t.Fatalf("不支持的颜色写法 %q", v)
	return rgba{}
}

func (c rgba) over(bg rgba) rgba {
	return rgba{
		r: c.r*c.a + bg.r*(1-c.a),
		g: c.g*c.a + bg.g*(1-c.a),
		b: c.b*c.a + bg.b*(1-c.a),
		a: 1,
	}
}

func wcagLuminance(c rgba) float64 {
	lin := func(v float64) float64 {
		x := v / 255
		if x <= 0.03928 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.r) + 0.7152*lin(c.g) + 0.0722*lin(c.b)
}

func contrastRatio(fg, bg rgba) float64 {
	l1, l2 := wcagLuminance(fg), wcagLuminance(bg)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}
