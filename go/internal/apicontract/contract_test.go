package apicontract

import (
	"strings"
	"testing"
)

// obsJSON 一个 JSON 观测。keys 会按原样存，比较时会排序。
func obsJSON(method string, status int, keys ...string) Observation {
	return Observation{
		Method:      method,
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Keys:        keys,
	}
}

// probeOK 声明方法成功 + 另一方法不被接受（Python 的常态）。
func probeOK(method string, keys ...string) Probe {
	altMethod := "POST"
	if method == "POST" {
		altMethod = "GET"
	}
	return Probe{
		Primary: obsJSON(method, 200, keys...),
		Alt:     obsJSON(altMethod, 404),
	}
}

func obsMarkdown(status int, headings ...string) Observation {
	return Observation{
		Method:      "GET",
		Status:      status,
		ContentType: "text/markdown; charset=utf-8",
		Headings:    headings,
	}
}

func rulesEndpoint() Endpoint {
	return Endpoint{ID: "rules", Method: "GET", Path: "/api/rules"}
}

// 正向：两侧键集一致 → 全部检查项通过。
func TestCompareAligned(t *testing.T) {
	res := Compare(rulesEndpoint(), probeOK("GET", "rules", "chains"), probeOK("GET", "chains", "rules"))
	if !res.OK() {
		t.Fatalf("应当全对齐，差异：%v", res.Differences)
	}
	if !res.Comparable {
		t.Fatal("可比对的端点被标成不可比对")
	}
	if len(res.Checks) != 5 { // route/method/status/content_type/keys
		t.Fatalf("检查项 = %d，期望 5", len(res.Checks))
	}
	if res.FieldsCompared != 2 || res.FieldsAligned != 2 {
		t.Fatalf("字段统计 = %d/%d，期望 2/2", res.FieldsAligned, res.FieldsCompared)
	}
}

// 反向用例：故意让 Go 多一个顶层键，必须报红。
// 这条测试是「防假绿」的核心——如果比对逻辑把多出来的键吞掉，
// 这里会直接失败。
func TestCompareDetectsExtraKey(t *testing.T) {
	py := probeOK("GET", "rules", "chains")
	goProbe := probeOK("GET", "rules", "chains", "debug")
	res := Compare(rulesEndpoint(), py, goProbe)
	if res.OK() {
		t.Fatal("Go 多一个顶层键却判成对齐：比对逻辑失效")
	}
	if len(res.Differences) != 1 {
		t.Fatalf("差异项 = %v，期望恰好 1 条", res.Differences)
	}
	d := res.Differences[0]
	if !strings.Contains(d, "rules.keys") || !strings.Contains(d, "debug") {
		t.Fatalf("差异描述没点名多出的键：%q", d)
	}

	if res.FieldsCompared != 3 || res.FieldsAligned != 2 {
		t.Fatalf("字段统计 = %d/%d，期望 2/3（多出的键不算对齐）",
			res.FieldsAligned, res.FieldsCompared)
	}

	sum := Summarize([]Result{res})
	if sum.Total != 5 || sum.Aligned != 4 {
		t.Fatalf("汇总 = %d/%d，期望 4/5", sum.Aligned, sum.Total)
	}
	if sum.FieldsCompared != 3 || sum.FieldsAligned != 2 {
		t.Fatalf("字段汇总 = %d/%d，期望 2/3", sum.FieldsAligned, sum.FieldsCompared)
	}
	if len(sum.Differences) != 1 {
		t.Fatalf("汇总丢了差异项：%v", sum.Differences)
	}
	if sum.EndpointAligned != 0 {
		t.Fatalf("有差异的端点不能算端点级对齐")
	}
}

// 反向用例：状态码不同必须报红。
func TestCompareDetectsStatus(t *testing.T) {
	py := probeOK("GET", "rules", "chains")
	goProbe := probeOK("GET", "rules", "chains")
	goProbe.Primary.Status = 500
	res := Compare(rulesEndpoint(), py, goProbe)
	if res.OK() {
		t.Fatal("状态码不同却判成对齐")
	}
	if !strings.Contains(strings.Join(res.Differences, "|"), "status") {
		t.Fatalf("差异里没有 status：%v", res.Differences)
	}
}

// 反向用例：方法面不同必须报红（Python 只认 POST，Go 认 GET+POST）。
func TestCompareDetectsMethodSurface(t *testing.T) {
	py := Probe{Primary: obsJSON("POST", 200, "ok"), Alt: obsJSON("GET", 404)}
	goProbe := Probe{Primary: obsJSON("POST", 200, "ok"), Alt: obsJSON("GET", 200, "ok")}
	res := Compare(Endpoint{ID: "selftest", Method: "POST", Path: "/api/selftest"}, py, goProbe)
	if res.OK() {
		t.Fatal("方法面不同却判成对齐")
	}
	joined := strings.Join(res.Differences, "|")
	if !strings.Contains(joined, "method") || !strings.Contains(joined, "GET") {
		t.Fatalf("方法差异描述不完整：%v", res.Differences)
	}
}

// 反向用例：report.md 少一个必需段落必须报红。
func TestCompareDetectsMissingHeading(t *testing.T) {
	ep := Endpoint{ID: "report.md", Method: "GET", Path: "/api/report.md", Markdown: true}
	py := Probe{Primary: obsMarkdown(200, "## 一、态势结论", "## 二、防护健康度分维度"), Alt: obsJSON("POST", 404)}
	goProbe := Probe{Primary: obsMarkdown(200, "## 结论", "## 证据"), Alt: obsJSON("POST", 405)}
	res := Compare(ep, py, goProbe)
	if res.OK() {
		t.Fatal("段落标题不同却判成对齐")
	}
	d := strings.Join(res.Differences, "|")
	if !strings.Contains(d, "headings") || !strings.Contains(d, "## 一、态势结论") {
		t.Fatalf("段落差异没点名缺失标题：%v", res.Differences)
	}
}

// 不可对拍端点：必须显式登记原因，且不计入分母——但不能消失。
func TestNotComparableIsRegisteredNotDropped(t *testing.T) {
	ep := Endpoint{ID: "answer", Method: "GET", Path: "/api/answer",
		NotComparable: "Python 侧无此端点（Go 新增 Web 入口）"}
	py := Probe{Primary: obsJSON("GET", 404), Alt: obsJSON("POST", 404)}
	goProbe := Probe{Primary: obsJSON("GET", 200, "ok", "card"), Alt: obsJSON("POST", 405)}
	res := Compare(ep, py, goProbe)
	if res.Comparable {
		t.Fatal("登记为不可对拍的端点被算成可比对")
	}
	if len(res.Checks) != 0 {
		t.Fatalf("不可对拍端点不应产生检查项：%v", res.Checks)
	}
	sum := Summarize([]Result{res})
	if sum.Total != 0 || sum.Aligned != 0 {
		t.Fatalf("不可对拍端点进了分母：%d/%d", sum.Aligned, sum.Total)
	}
	if sum.NotComparable != 1 || len(sum.RegisteredAbsent) != 1 {
		t.Fatalf("不可对拍端点没有被登记：%+v", sum)
	}
	if !strings.Contains(sum.RegisteredAbsent[0], "Python 侧无此端点") {
		t.Fatalf("登记项没带原因：%v", sum.RegisteredAbsent)
	}
}

// 路由清单差集：交集/仅 Python/仅 Go 必须算对。
func TestDiffRoutes(t *testing.T) {
	py := []Route{
		{"GET", "/api/ping"},
		{"POST", "/api/selftest"},
		{"GET", "/api/ueba"},
	}
	goRoutes := []Route{
		{"GET", "/api/ping"},
		{"GET", "/api/selftest"},
		{"POST", "/api/selftest"},
		{"GET", "/api/answer"},
	}
	inv := DiffRoutes(py, goRoutes)
	if len(inv.Both) != 2 {
		t.Fatalf("交集 = %v，期望 2 条（GET ping + POST selftest）", inv.Both)
	}
	if len(inv.PythonOnly) != 1 || inv.PythonOnly[0].String() != "GET /api/ueba" {
		t.Fatalf("仅 Python = %v，期望只有 GET /api/ueba", inv.PythonOnly)
	}
	if len(inv.GoOnly) != 2 {
		t.Fatalf("仅 Go = %v，期望 2 条", inv.GoOnly)
	}
}
