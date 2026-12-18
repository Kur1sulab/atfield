package main

// contract.go —— HTTP 契约对拍（`parity -contract`）。
//
// 规则层对拍回答「告警集合是否一致」；这里回答「同一个端点，两版回给
// 前端的 JSON 是否同一份契约」。两侧都由**进程真的回一次请求**：
//
//	Python：子进程启动 atfield.server + 真实 Core，data_dir 指到临时目录，
//	        不启动采集器、不需要 root；只塞 2 条写死事件当底料。
//	Go：    httptest + 内存 store + 注入的 SelfTest，不读本机进程表。
//
// 路由清单另外用 AST 从 atfield/server.py 静态抽取（见 py_routes.py），
// Go 侧用 api.Server.Routes()（与注册同一张表）。这样「Python 77 : Go N、
// 交集多少」是代码事实，不靠手数。
//
// 不可对拍的端点必须写进 Endpoint.NotComparable 并给出原因；登记项不进
// 分母，但会在输出里单列——「没比」和「比过了」必须长得不一样。

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/api"
	"github.com/Kur1sulab/atfield/go/internal/apicontract"
	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

//go:embed testdata/pyfix/py_fixture.py
var pyFixtureScript string

//go:embed testdata/pyfix/py_routes.py
var pyRoutesScript string

const contractVersion = "1.1.3-contract"

// contractEndpoints 参与字段级对拍的端点。
//
// 选择标准：核心读路径 + 前端首屏真正依赖的端点。写操作里只放
// /api/selftest（合成事件，不碰主机）；firewall/respond/decoy 这类
// 会改系统状态的端点不做自动对拍，避免对拍本身成为一次真实处置。
func contractEndpoints() []apicontract.Endpoint {
	post := map[string]string{"X-Requested-With": "atfield"}
	return []apicontract.Endpoint{
		{ID: "ping", Method: "GET", Path: "/api/ping"},
		{ID: "version", Method: "GET", Path: "/api/version"},
		{ID: "auth/me", Method: "GET", Path: "/api/auth/me"},
		{ID: "overview", Method: "GET", Path: "/api/overview"},
		{ID: "rules", Method: "GET", Path: "/api/rules"},
		{ID: "events", Method: "GET", Path: "/api/events"},
		{ID: "findings", Method: "GET", Path: "/api/findings"},
		{ID: "incidents", Method: "GET", Path: "/api/incidents"},
		{ID: "tickets", Method: "GET", Path: "/api/tickets"},
		{ID: "timeline", Method: "GET", Path: "/api/timeline"},
		{ID: "actions", Method: "GET", Path: "/api/actions"},
		{ID: "assets", Method: "GET", Path: "/api/assets"},
		{ID: "governance", Method: "GET", Path: "/api/governance"},
		{ID: "audit", Method: "GET", Path: "/api/audit"},
		{ID: "audit/verify", Method: "GET", Path: "/api/audit/verify"},
		{ID: "audit/verify.post", Method: "POST", Path: "/api/audit/verify", Headers: post},
		{ID: "barrier", Method: "GET", Path: "/api/barrier"},
		{ID: "selftest", Method: "POST", Path: "/api/selftest", Headers: post},
		{ID: "report.md", Method: "GET", Path: "/api/report.md", Markdown: true},
		{
			ID: "answer", Method: "GET", Path: "/api/answer",
			NotComparable: "Python 侧没有 /api/answer 也没有 --answer CLI；答题卡 Web 入口与答案卡命令都是 Go 版新增，Python 兼容壳未实现该契约",
		},
		{
			ID: "stream", Method: "GET", Path: "/api/stream",
			NotComparable: "SSE 长连接（每 2s 推一次 overview），没有一问一答的终止响应",
		},
	}
}

// runContract 执行一次契约对拍。退出码：0=可比项全对齐，2=有差异，3=执行失败。
func runContract(o options) int {
	outDir := o.contractOut
	work := filepath.Join(outDir, "work")
	if err := os.RemoveAll(work); err != nil {
		return fail("清理契约工作目录: %v", err)
	}
	if err := os.MkdirAll(work, 0o755); err != nil {
		return fail("建契约工作目录: %v", err)
	}

	// ---- 1. 两侧路由清单（代码事实，不靠手数）----
	pyRoutes, branchOnly, err := pythonRoutes(o, work)
	if err != nil {
		return fail("%v", err)
	}

	st, err := store.New(store.Config{MemoryOnly: true})
	if err != nil {
		return fail("建内存 store: %v", err)
	}
	defer st.Close()
	// 审计链按生产装配方式挂上：否则 /api/governance 会少一个 audit 键，
	// 对拍会把「夹具没接线」误报成「实现缺字段」。
	auditCfg := store.DefaultAuditConfig()
	auditCfg.Dir = filepath.Join(work, "go-audit")
	auditLog, err := store.OpenAudit(auditCfg)
	if err != nil {
		return fail("打开审计链: %v", err)
	}
	defer auditLog.Close()
	st.AttachAudit(auditLog)
	seedGoStore(st)

	goSrv := api.New(api.Config{
		Store:     st,
		Version:   contractVersion,
		Host:      "CONTRACT-HOST",
		User:      "contract",
		StartedAt: 1735689600,
		Now:       func() time.Time { return time.Unix(1735689602, 0) },
		SelfTest: func() []api.SelfTestRow {
			return []api.SelfTestRow{
				{Name: "process", Mode: "poll", Interval: "2s", Available: true},
				{Name: "network", Mode: "poll", Interval: "3s", Available: false, Reason: "契约夹具：固定不可用"},
			}
		},
	})
	goTS := httptest.NewServer(goSrv.Handler())
	defer goTS.Close()

	inv := apicontract.DiffRoutes(pyRoutes, goRoutes(goSrv.Routes()))
	inv.BranchOnlyTotal = branchOnly

	// ---- 2. Python 侧夹具（真实路由 + 真实 Core，临时 data_dir）----
	fixturePath := filepath.Join(work, "py_fixture.py")
	if err := os.WriteFile(fixturePath, []byte(pyFixtureScript), 0o644); err != nil {
		return fail("写 Python 夹具: %v", err)
	}
	pyBase, stopPy, err := startPythonFixture(o, fixturePath)
	if err != nil {
		return fail("%v", err)
	}
	defer stopPy()

	// ---- 3. 逐端点观测 ----
	client := &http.Client{
		// 回环地址不走本机代理：用户 shell 里常有 HTTPS_PROXY，
		// 让 127.0.0.1 的请求经由代理会直接把对拍打死。
		Transport: &http.Transport{Proxy: nil},
		Timeout:   20 * time.Second,
	}
	results := make([]apicontract.Result, 0, len(contractEndpoints()))
	observed := make(map[string]map[string]apicontract.Probe, len(contractEndpoints()))
	for _, ep := range contractEndpoints() {
		if ep.NotComparable != "" {
			// 登记项不发请求：/api/stream 是长连接，发了会把对拍挂住。
			results = append(results, apicontract.Compare(ep, apicontract.Probe{}, apicontract.Probe{}))
			continue
		}
		pyProbe := probePair(client, pyBase, ep)
		goProbe := probePair(client, goTS.URL, ep)
		results = append(results, apicontract.Compare(ep, pyProbe, goProbe))
		observed[ep.ID] = map[string]apicontract.Probe{"python": pyProbe, "go": goProbe}
	}
	sum := apicontract.Summarize(results)

	printContract(inv, sum)
	if err := writeContractArtifacts(outDir, inv, sum, observed); err != nil {
		return fail("写契约报告: %v", err)
	}

	for _, r := range results {
		if r.Comparable && !r.OK() {
			return exitMismatch
		}
	}
	return exitOK
}

// pythonRoutes 跑 AST 脚本，拿 Python 侧路由声明。
func pythonRoutes(o options, work string) ([]apicontract.Route, int, error) {
	script := filepath.Join(work, "py_routes.py")
	if err := os.WriteFile(script, []byte(pyRoutesScript), 0o644); err != nil {
		return nil, 0, fmt.Errorf("写路由抽取脚本: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.python, script, "--py-dir", abs(o.pyDir))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, 0, fmt.Errorf("抽取 Python 路由失败（%v）：%s", err, tail(stderr.String(), 2000))
	}
	var got struct {
		Routes []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes"`
		BranchOnlyTotal int `json:"branch_only_total"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, 0, fmt.Errorf("解析路由清单: %w（输出：%s）", err, tail(string(raw), 500))
	}
	out := make([]apicontract.Route, 0, len(got.Routes))
	for _, r := range got.Routes {
		out = append(out, apicontract.Route{Method: r.Method, Path: r.Path})
	}
	return out, got.BranchOnlyTotal, nil
}

// startPythonFixture 启动 Python 夹具，返回 base URL 与停止函数。
func startPythonFixture(o options, script string) (string, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	cmd := exec.CommandContext(ctx, o.python, script, "--py-dir", abs(o.pyDir))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return "", nil, fmt.Errorf("Python 夹具 stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return "", nil, fmt.Errorf("Python 夹具 stdout: %w", err)
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return "", nil, fmt.Errorf("启动 Python 夹具: %w", err)
	}

	portCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		if sc.Scan() {
			portCh <- strings.TrimSpace(sc.Text())
			// 继续把 stdout 读干净，避免子进程写满管道卡住。
			for sc.Scan() {
			}
			return
		}
		errCh <- fmt.Errorf("Python 夹具未输出端口：%s", tail(stderr.String(), 2000))
	}()

	var port string
	select {
	case port = <-portCh:
	case err := <-errCh:
		_ = cmd.Process.Kill()
		cancel()
		return "", nil, err
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		cancel()
		return "", nil, fmt.Errorf("Python 夹具启动超时（60s）：%s", tail(stderr.String(), 2000))
	}
	if port == "" {
		_ = cmd.Process.Kill()
		cancel()
		return "", nil, fmt.Errorf("Python 夹具端口为空：%s", tail(stderr.String(), 2000))
	}
	base := "http://127.0.0.1:" + port

	// 等 /api/ping 真的能回话：端口打印出来不等于 handler 已就绪。
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := client.Get(base + "/api/ping")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			cancel()
			return "", nil, fmt.Errorf("Python 夹具 20s 内未就绪：%v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	stop := func() {
		_ = stdin.Close() // 夹具读到 EOF 自行退出
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		cancel()
	}
	return base, stop, nil
}

// probePair 同一端点打两次：声明方法 + 另一方法（比方法面）。
func probePair(client *http.Client, base string, ep apicontract.Endpoint) apicontract.Probe {
	alt := "POST"
	if strings.EqualFold(ep.Method, "POST") {
		alt = "GET"
	}
	return apicontract.Probe{
		Primary: probeOne(client, base, ep, ep.Method),
		Alt:     probeOne(client, base, ep, alt),
	}
}

// probeOne 发一次请求并抽取契约面（状态码/Content-Type/顶层键或标题）。
func probeOne(client *http.Client, base string, ep apicontract.Endpoint, method string) apicontract.Observation {
	obs := apicontract.Observation{Method: method}
	var body io.Reader
	if method == "POST" {
		payload := ep.Body
		if payload == nil {
			payload = map[string]any{}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			obs.Err = "构造请求体: " + err.Error()
			return obs
		}
		body = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, base+ep.Path, body)
	if err != nil {
		obs.Err = err.Error()
		return obs
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		// Python 的写路径统一要 CSRF 头；缺了会得到 403，而不是
		// 「这个路径不认识」的 404——方法面对拍就会被 403 污染。
		req.Header.Set("X-Requested-With", "atfield")
	}
	for k, v := range ep.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		obs.Err = err.Error()
		return obs
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		obs.Err = "读响应: " + err.Error()
		return obs
	}
	obs.Status = resp.StatusCode
	obs.ContentType = resp.Header.Get("Content-Type")
	obs.ContentDisposition = resp.Header.Get("Content-Disposition")

	if ep.Markdown {
		obs.Headings = markdownHeadings(string(raw))
		return obs
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		obs.Err = "JSON 解析失败: " + err.Error()
		obs.Body = tail(string(raw), 300)
		return obs
	}
	obs.Keys = make([]string, 0, len(obj))
	for k := range obj {
		obs.Keys = append(obs.Keys, k)
	}
	sort.Strings(obs.Keys)
	return obs
}

// markdownHeadings 抽 "## " 二级标题。报告契约比的是段落结构，不是正文。
func markdownHeadings(body string) []string {
	out := make([]string, 0, 16)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "## ") {
			out = append(out, line)
		}
	}
	return out
}

// seedGoStore 与 Python 夹具同源的两条事件（eid/ts 写死）。
func seedGoStore(st *store.Store) {
	pid, ppid := 4242, 1
	_ = st.AddEvents([]model.Event{
		{
			Kind: "process.start", Source: "contract", TS: 1735689600,
			Host: "CONTRACT-HOST", User: "contract", PID: &pid, PPID: &ppid,
			Process: "sh", Cmdline: "sh -c true", Path: "/bin/sh",
			Severity: "info", EID: "contract-1",
		},
		{
			Kind: "net.connect", Source: "contract", TS: 1735689601,
			Host: "CONTRACT-HOST", User: "contract", PID: &pid,
			Process: "sh", Path: "127.0.0.1:8866", Severity: "info",
			Subject: map[string]any{
				"raddr": "127.0.0.1:8866", "rport": 8866,
				"rip": "127.0.0.1", "public": false,
			},
			EID: "contract-2",
		},
	})
}

// goRoutes 把 api.Route 转成对拍用的 Route。
func goRoutes(rs []api.Route) []apicontract.Route {
	out := make([]apicontract.Route, 0, len(rs))
	for _, r := range rs {
		out = append(out, apicontract.Route{Method: r.Method, Path: r.Path})
	}
	return out
}

// printContract 终端输出：路由清单 → 端点明细 → 汇总行。
func printContract(inv apicontract.RouteInventory, sum apicontract.Summary) {
	fmt.Println("== 路由清单（代码事实，不手数）==")
	fmt.Printf("Python %d（GET %d / POST %d） : Go %d（GET %d / POST %d）\n",
		len(inv.Python), countMethod(inv.Python, "GET"), countMethod(inv.Python, "POST"),
		len(inv.Go), countMethod(inv.Go, "GET"), countMethod(inv.Go, "POST"))
	if inv.BranchOnlyTotal > 0 && inv.BranchOnlyTotal != len(inv.Python) {
		fmt.Printf("（Python 的 /api/firewall/ 前缀分发展开为 5 个具体动作；设计评审口径不展开时为 %d）\n",
			inv.BranchOnlyTotal)
	}
	fmt.Printf("交集 %d；仅 Python %d；仅 Go %d\n", len(inv.Both), len(inv.PythonOnly), len(inv.GoOnly))
	if len(inv.GoOnly) > 0 {
		fmt.Printf("仅 Go（Python 无此端点，按新增登记）：%s\n", joinRoutes(inv.GoOnly))
	}
	if len(inv.PythonOnly) > 0 && len(inv.PythonOnly) <= 12 {
		fmt.Printf("仅 Python：%s\n", joinRoutes(inv.PythonOnly))
	}

	fmt.Println("\n== 端点契约（路由 / 方法 / 状态码 / Content-Type / 顶层键或段落）==")
	for _, r := range sum.Results {
		if !r.Comparable {
			fmt.Printf("[登记] %-16s %-4s %-18s 不可对拍 — %s\n", r.ID, r.Method, r.Path, r.NotComparableReason)
			continue
		}
		mark := "✓"
		if !r.OK() {
			mark = "✗"
		}
		fmt.Printf("[%s] %-16s %-4s %-18s %d/%d 项\n", mark, r.ID, r.Method, r.Path, passed(r), len(r.Checks))
		for _, d := range r.Differences {
			fmt.Printf("      %s\n", d)
		}
	}

	ids := make([]string, 0, 8)
	for _, r := range sum.Results {
		if r.Comparable && !r.OK() {
			ids = append(ids, r.ID+"("+strings.Join(failedAspects(r), ",")+")")
		}
	}
	sort.Strings(ids)
	fmt.Printf("\ncontract: aligned %d / total %d，differences: [%s]\n",
		sum.EndpointAligned, sum.Comparable, strings.Join(ids, ", "))
	fmt.Printf("检查项：%d / %d 通过（分母=可比端点×5 项）\n", sum.Aligned, sum.Total)
	fmt.Printf("字段：%d / %d 对齐（顶层键按端点合并；report.md 按段落标题）\n",
		sum.FieldsAligned, sum.FieldsCompared)
	if sum.NotComparable > 0 {
		fmt.Printf("登记不可对拍 %d 项：%s\n", sum.NotComparable, strings.Join(sum.RegisteredAbsent, "；"))
	}
	// 写操作不是「忘了比」，是「不能自动比」：respond 会杀进程、firewall 会改
	// pf、updates/users 会改磁盘与账号。对拍工具不执行有副作用的请求。
	fmt.Println("未纳入（显式）：写操作端点（respond / firewall / decoy / updates / users / intel / " +
		"suppress / ticket / playbook / canary / ai / monthly / inventory / compliance / export）" +
		"—— 对拍会真实改变主机状态，不自动执行")
}

func passed(r apicontract.Result) int {
	n := 0
	for _, c := range r.Checks {
		if c.OK {
			n++
		}
	}
	return n
}

func failedAspects(r apicontract.Result) []string {
	out := make([]string, 0, 2)
	for _, c := range r.Checks {
		if !c.OK {
			out = append(out, c.Aspect)
		}
	}
	return out
}

func countMethod(rs []apicontract.Route, method string) int {
	n := 0
	for _, r := range rs {
		if r.Method == method {
			n++
		}
	}
	return n
}

func joinRoutes(rs []apicontract.Route) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, ", ")
}

// writeContractArtifacts 落 JSON + Markdown，便于复查与贴进 MIGRATION。
func writeContractArtifacts(outDir string, inv apicontract.RouteInventory,
	sum apicontract.Summary, observed map[string]map[string]apicontract.Probe) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	payload := map[string]any{
		"routes":       inv,
		"summary":      sum,
		"observations": observed,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "report.json"), raw, 0o644); err != nil {
		return err
	}

	var b strings.Builder
	b.WriteString("# HTTP 契约对拍\n\n")
	b.WriteString(fmt.Sprintf("- Python 路由 %d（GET %d / POST %d）\n",
		len(inv.Python), countMethod(inv.Python, "GET"), countMethod(inv.Python, "POST")))
	b.WriteString(fmt.Sprintf("- Go 路由 %d（GET %d / POST %d）\n",
		len(inv.Go), countMethod(inv.Go, "GET"), countMethod(inv.Go, "POST")))
	b.WriteString(fmt.Sprintf("- 交集 %d；仅 Python %d；仅 Go %d\n",
		len(inv.Both), len(inv.PythonOnly), len(inv.GoOnly)))
	b.WriteString(fmt.Sprintf("- 端点级对齐：%d / %d；检查项：%d / %d；字段：%d / %d\n\n",
		sum.EndpointAligned, sum.Comparable, sum.Aligned, sum.Total,
		sum.FieldsAligned, sum.FieldsCompared))

	b.WriteString("| 端点 | 方法 | 路径 | 结果 | 差异 |\n|---|---|---|---|---|\n")
	for _, r := range sum.Results {
		status := "对齐"
		if !r.Comparable {
			status = "不可对拍"
		} else if !r.OK() {
			status = "差异"
		}
		detail := strings.Join(r.Differences, "；")
		if !r.Comparable {
			detail = r.NotComparableReason
		}
		b.WriteString(fmt.Sprintf("| %s | %s | `%s` | %s | %s |\n", r.ID, r.Method, r.Path, status, detail))
	}
	b.WriteString("\n## 仅 Go 的路由（Python 无，按新增登记）\n\n")
	for _, r := range inv.GoOnly {
		b.WriteString("- `" + r.String() + "`\n")
	}
	if len(inv.GoOnly) == 0 {
		b.WriteString("- （无）\n")
	}
	return os.WriteFile(filepath.Join(outDir, "report.md"), []byte(b.String()), 0o644)
}
