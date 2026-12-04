// Package apicontract 是 Python 版 ↔ Go 版 HTTP 契约的对拍判据。
//
// 规则层对拍（internal/parity）回答的是「同一份事件流，两版告警集合是否
// 一致」；这一层回答的是另一个问题：
//
//	同一个端点，两版的路由、方法、状态码、顶层字段是否一致？
//
// 为什么必须单独做：前端 app.js 是两版共用的一份。字段名漂一个字母，
// HTTP 依然 200、JSON 依然合法，只是控制台白屏或数字变 0——这类 bug
// 在规则对拍里完全看不见。
//
// 判据只认「观测到的响应」，不认「代码里写了什么」：两侧都由进程真的
// 回一次请求，再由这里比对。任何一侧没有路由、方法不认、状态码不同、
// 顶层键多一个少一个，都算差异，并且差异项**不许静默丢弃**——只能
// 在 Endpoint.NotComparable 里显式登记原因，登记项不计入分母但会单独
// 列出，保证「没比」和「比过了」在报告里长得不一样。
package apicontract

import (
	"fmt"
	"sort"
	"strings"
)

// Endpoint 一条要对拍的端点。
type Endpoint struct {
	// ID 报告里的稳定标识（一般用去掉 /api/ 前缀的路径）。
	ID string
	// Method 声明方法：GET 或 POST。
	Method string
	// Path 请求路径（两侧相同；Python 不支持某端点时在 NotComparable 说明）。
	Path string
	// Body POST 请求体；nil 时发 {}。
	Body map[string]any
	// Headers 额外请求头（X-Requested-With 等）。
	Headers map[string]string
	// Markdown 响应是 text/markdown：比对 Content-Type 与 "## " 标题集合，
	// 而不是 JSON 顶层键。
	Markdown bool
	// NotComparable 非空表示显式登记为「不可对拍」，值即原因。
	// 这类端点不进分母，但必须在报告里单独列出——不能靠删掉它让数字好看。
	NotComparable string
}

// Observation 对一侧的一次请求观测。
type Observation struct {
	Method             string   `json:"method"`
	Status             int      `json:"status"`
	ContentType        string   `json:"content_type"`
	ContentDisposition string   `json:"content_disposition,omitempty"`
	Keys               []string `json:"keys,omitempty"`
	Headings           []string `json:"headings,omitempty"`
	Body               string   `json:"body,omitempty"` // 非 JSON/失败时的样本（截断）
	Err                string   `json:"err,omitempty"`
}

// Probe 同一端点两次观测：声明方法（Primary）与另一方法（Alt）。
//
// Alt 用来比「方法面」：Python 的 /api/selftest 只认 POST，Go 同时认
// GET+POST——只发声明方法永远看不出来这个差异。
type Probe struct {
	Primary Observation `json:"primary"`
	Alt     Observation `json:"alt"`
}

// Check 一条检查项。
type Check struct {
	Endpoint string `json:"endpoint"`
	Aspect   string `json:"aspect"` // route | method | status | content_type | keys | headings
	OK       bool   `json:"ok"`
	Detail   string `json:"detail,omitempty"`
}

// Result 一个端点的对拍结果。
type Result struct {
	ID                  string   `json:"id"`
	Method              string   `json:"method"`
	Path                string   `json:"path"`
	Comparable          bool     `json:"comparable"`
	NotComparableReason string   `json:"not_comparable_reason,omitempty"`
	Checks              []Check  `json:"checks,omitempty"`
	Differences         []string `json:"differences,omitempty"`
	// FieldsCompared / FieldsAligned 字段级统计（按端点计）：
	// JSON 端点取两侧顶层键的并集与交集；Markdown 端点取段落标题。
	FieldsCompared int `json:"fields_compared,omitempty"`
	FieldsAligned  int `json:"fields_aligned,omitempty"`
}

// OK 该端点全部检查项通过。不可对拍端点永远返回 false（不能冒充对齐）。
func (r Result) OK() bool {
	if !r.Comparable {
		return false
	}
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return true
}

// Compare 比对同一端点在两侧的观测。
func Compare(ep Endpoint, py, goProbe Probe) Result {
	res := Result{ID: ep.ID, Method: ep.Method, Path: ep.Path}
	if ep.NotComparable != "" {
		res.Comparable = false
		res.NotComparableReason = ep.NotComparable
		return res
	}
	res.Comparable = true

	add := func(aspect string, ok bool, detail string) {
		c := Check{Endpoint: ep.ID, Aspect: aspect, OK: ok, Detail: detail}
		res.Checks = append(res.Checks, c)
		if !ok {
			res.Differences = append(res.Differences, ep.ID+"."+aspect+": "+detail)
		}
	}

	pyOK := routeExists(py.Primary)
	goOK := routeExists(goProbe.Primary)
	switch {
	case !pyOK && !goOK:
		add("route", false, "两侧都没有该路由（Python "+describe(py.Primary)+"，Go "+describe(goProbe.Primary)+"）")
	case !pyOK:
		add("route", false, "Python 侧路由不存在（"+describe(py.Primary)+"）")
	case !goOK:
		add("route", false, "Go 侧路由不存在（"+describe(goProbe.Primary)+"）")
	default:
		add("route", true, "")
	}

	pyMethods := acceptedMethods(py)
	goMethods := acceptedMethods(goProbe)
	if strings.Join(pyMethods, ",") != strings.Join(goMethods, ",") {
		add("method", false, fmt.Sprintf("方法面不同：Python 接受 [%s]，Go 接受 [%s]",
			strings.Join(pyMethods, ","), strings.Join(goMethods, ",")))
	} else {
		add("method", true, "")
	}

	if py.Primary.Status != goProbe.Primary.Status {
		add("status", false, fmt.Sprintf("状态码不同：Python %d，Go %d", py.Primary.Status, goProbe.Primary.Status))
	} else {
		add("status", true, "")
	}

	if strings.TrimSpace(py.Primary.ContentType) != strings.TrimSpace(goProbe.Primary.ContentType) {
		add("content_type", false, fmt.Sprintf("Content-Type 不同：Python %q，Go %q",
			py.Primary.ContentType, goProbe.Primary.ContentType))
	} else {
		add("content_type", true, "")
	}

	if ep.Markdown {
		res.FieldsCompared = len(py.Primary.Headings)
		res.FieldsAligned = commonLen(py.Primary.Headings, goProbe.Primary.Headings)
		missing := diffStrings(py.Primary.Headings, goProbe.Primary.Headings)
		extra := diffStrings(goProbe.Primary.Headings, py.Primary.Headings)
		if len(missing) > 0 || len(extra) > 0 {
			add("headings", false, fmt.Sprintf("段落标题不同：Go 缺 %v；Go 多 %v", missing, extra))
		} else {
			add("headings", true, "")
		}
	} else {
		res.FieldsCompared = unionLen(py.Primary.Keys, goProbe.Primary.Keys)
		res.FieldsAligned = commonLen(py.Primary.Keys, goProbe.Primary.Keys)
		missing := diffStrings(py.Primary.Keys, goProbe.Primary.Keys)
		extra := diffStrings(goProbe.Primary.Keys, py.Primary.Keys)
		if len(missing) > 0 || len(extra) > 0 {
			add("keys", false, fmt.Sprintf("顶层键不同：Go 缺 %v；Go 多 %v", missing, extra))
		} else if py.Primary.Err != "" || goProbe.Primary.Err != "" {
			add("keys", false, fmt.Sprintf("响应无法解析：Python %q，Go %q", py.Primary.Err, goProbe.Primary.Err))
		} else {
			add("keys", true, "")
		}
	}
	return res
}

// routeExists 路由是否被服务端认识。
// 404/405/501 视为「不认识」：Python 对未知 API 回 404，Go 的 ServeMux
// 对方法不匹配回 405，BaseHTTPRequestHandler 对未实现方法回 501。
func routeExists(o Observation) bool {
	if o.Err != "" {
		return false
	}
	switch o.Status {
	case 0, 404, 405, 501:
		return false
	}
	return true
}

// acceptedMethods 该端点接受的方法集合（GET 在前，保证输出稳定）。
func acceptedMethods(p Probe) []string {
	out := make([]string, 0, 2)
	for _, o := range []Observation{p.Primary, p.Alt} {
		if routeExists(o) && o.Method != "" {
			m := strings.ToUpper(o.Method)
			if !contains(out, m) {
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

func describe(o Observation) string {
	if o.Err != "" {
		return "请求失败: " + o.Err
	}
	return fmt.Sprintf("HTTP %d", o.Status)
}

// diffStrings a 有而 b 没有的元素（排序后）。
func diffStrings(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, s := range b {
		set[s] = true
	}
	out := make([]string, 0)
	for _, s := range a {
		if !set[s] {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func unionLen(a, b []string) int {
	set := make(map[string]bool, len(a)+len(b))
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		set[s] = true
	}
	return len(set)
}

func commonLen(a, b []string) int {
	set := make(map[string]bool, len(b))
	for _, s := range b {
		set[s] = true
	}
	n := 0
	for _, s := range a {
		if set[s] {
			n++
		}
	}
	return n
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// Summary 汇总。
type Summary struct {
	Aligned          int      `json:"aligned"`
	Total            int      `json:"total"`
	Differences      []string `json:"differences"`
	Comparable       int      `json:"comparable_endpoints"`
	EndpointAligned  int      `json:"aligned_endpoints"`
	NotComparable    int      `json:"not_comparable_endpoints"`
	FieldsCompared   int      `json:"fields_compared"`
	FieldsAligned    int      `json:"fields_aligned"`
	Results          []Result `json:"results"`
	RegisteredAbsent []string `json:"registered_not_comparable,omitempty"`
}

// Summarize 汇总全部端点。
//
// aligned/total 数的是**检查项**（一个端点 5 项左右），不是端点数；
// 端点级另有 EndpointAligned/Comparable 两个数，避免「5 项里对 4 项」
// 被读成「这个端点通了」。
func Summarize(results []Result) Summary {
	s := Summary{Results: results}
	for _, r := range results {
		if !r.Comparable {
			s.NotComparable++
			s.RegisteredAbsent = append(s.RegisteredAbsent, r.ID+"（"+r.NotComparableReason+"）")
			continue
		}
		s.Comparable++
		ok := true
		for _, c := range r.Checks {
			s.Total++
			if c.OK {
				s.Aligned++
			} else {
				ok = false
			}
		}
		if ok {
			s.EndpointAligned++
		}
		s.FieldsCompared += r.FieldsCompared
		s.FieldsAligned += r.FieldsAligned
		s.Differences = append(s.Differences, r.Differences...)
	}
	sort.Strings(s.Differences)
	return s
}

// Percentage 对齐率（百分比，分母为 0 时返回 0）。
func (s Summary) Percentage() float64 {
	if s.Total == 0 {
		return 0
	}
	return float64(s.Aligned) / float64(s.Total) * 100
}

// Route 一条路由（方法 + 路径）。
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

func (r Route) String() string { return r.Method + " " + r.Path }

// RouteInventory 两侧路由清单与差集。
type RouteInventory struct {
	Python     []Route `json:"python"`
	Go         []Route `json:"go"`
	Both       []Route `json:"both"`
	PythonOnly []Route `json:"python_only"`
	GoOnly     []Route `json:"go_only"`
	// BranchOnlyTotal Python 侧只认 `path ==` 分支、不展开前缀分发时的
	// 路由数。设计评审当年用的是这个口径；两个数一起留着，避免「换尺子
	// 让数字好看」的嫌疑。
	BranchOnlyTotal int `json:"branch_only_total,omitempty"`
}

// DiffRoutes 比对两侧路由清单。按 (path, method) 排序，输出可复现。
func DiffRoutes(py, goRoutes []Route) RouteInventory {
	inv := RouteInventory{Python: sortRoutes(py), Go: sortRoutes(goRoutes)}
	inGo := make(map[string]bool, len(goRoutes))
	for _, r := range goRoutes {
		inGo[r.String()] = true
	}
	inPy := make(map[string]bool, len(py))
	for _, r := range py {
		inPy[r.String()] = true
	}
	for _, r := range inv.Python {
		if inGo[r.String()] {
			inv.Both = append(inv.Both, r)
		} else {
			inv.PythonOnly = append(inv.PythonOnly, r)
		}
	}
	for _, r := range inv.Go {
		if !inPy[r.String()] {
			inv.GoOnly = append(inv.GoOnly, r)
		}
	}
	return inv
}

func sortRoutes(rs []Route) []Route {
	out := append([]Route(nil), rs...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}
