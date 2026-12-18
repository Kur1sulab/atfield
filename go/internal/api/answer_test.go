package api

// answer_test.go —— 答复卡三个端点的契约测试。
//
// 背景：2026-12-03 哥哥拍板「心之壁以 Web 为入口」。既然 Web 是入口，
// 浏览器里就必须能拿到和 CLI --answer 同一张卡，且导出与自检都真的能用。
// 这里测的就是这三件事，不测样式（样式由 design-review 活 DOM 审计负责）。

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestAnswerCardEndpoint 答复卡 JSON：外层 ok+card，字段名与 answercard.Card 契约一致。
func TestAnswerCardEndpoint(t *testing.T) {
	f := newFixture(t, nil)
	seed(t, f.store)

	code, obj := f.get(t, "/api/answer")
	if code != http.StatusOK {
		t.Fatalf("GET /api/answer = %d，期望 200", code)
	}
	if obj["ok"] != true {
		t.Fatalf("ok = %v，期望 true", obj["ok"])
	}
	card, ok := obj["card"].(map[string]any)
	if !ok {
		t.Fatalf("card 不是对象：%#v", obj["card"])
	}
	for _, key := range []string{
		"inquiry_id", "host", "generated_at", "conclusion", "sentence",
		"walls", "evidence", "evidence_summary", "blindspots", "blindspot_inquiries", "next_steps",
	} {
		if _, exists := card[key]; !exists {
			t.Fatalf("答复卡缺少字段 %q；card=%v", key, card)
		}
	}
	if card["host"] != "testhost" {
		t.Fatalf("host = %v，期望 testhost（必须来自服务配置，不是占位）", card["host"])
	}
	if walls, _ := card["walls"].([]any); len(walls) != 5 {
		t.Fatalf("walls 行数 = %d，期望 5 堵墙（缺的墙按无证据计，不许省略）", len(walls))
	}
	summary, _ := card["evidence_summary"].(map[string]any)
	if summary == nil || summary["total"] == nil {
		t.Fatalf("evidence_summary 缺失或没有 total：%v", card["evidence_summary"])
	}
}

// TestReportMarkdownEndpointIsAttachment 导出端点：Python 版同路径同语义。
func TestReportMarkdownEndpointIsAttachment(t *testing.T) {
	f := newFixture(t, nil)
	seed(t, f.store)

	resp, err := http.Get(f.ts.URL + "/api/report.md")
	if err != nil {
		t.Fatalf("GET /api/report.md: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 = %d，期望 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/markdown") {
		t.Fatalf("Content-Type = %q，期望 text/markdown", ct)
	}
	if disp := resp.Header.Get("Content-Disposition"); !strings.Contains(disp, "attachment") || !strings.Contains(disp, "atfield-report-") {
		t.Fatalf("Content-Disposition = %q，期望 attachment + atfield-report-<ts>.md", disp)
	}
	body, _ := io.ReadAll(resp.Body)
	text := string(body)
	for _, want := range []string{"# 心之壁 · 应急答题卡", "## 结论", "### 五堵墙", "## 证据", "问诊"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Markdown 缺少 %q；前 200 字节：%q", want, firstN(text, 200))
		}
	}
	if strings.Contains(text, "password=") || strings.Contains(text, "Bearer ") {
		t.Fatalf("导出的卡里出现了凭据形状的串：%q", firstN(text, 200))
	}
	for _, want := range []string{"盲区问询", "`collection_missing`", "影响：", "下一步探测：", "`missing`"} {
		if !strings.Contains(text, want) {
			t.Fatalf("Markdown 缺少盲区问询字段 %q；前 600 字节：%q", want, firstN(text, 600))
		}
	}
}

// TestSelfTestEndpointRunsRealProbes 自检端点：返回真实采集通道表，不是写死的。
func TestSelfTestEndpointRunsRealProbes(t *testing.T) {
	f := newFixture(t, nil)

	code, obj := f.post(t, "/api/selftest", "", true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/selftest = %d，期望 200；body=%v", code, obj)
	}
	if obj["platform"] == "" || obj["platform"] == nil {
		t.Fatalf("platform 为空，说明没走真实 collector.Registry")
	}
	raw, ok := obj["collectors"].([]any)
	if !ok || len(raw) == 0 {
		t.Fatalf("collectors 不是非空数组：%#v", obj["collectors"])
	}
	if total, _ := obj["total"].(float64); int(total) != len(raw) {
		t.Fatalf("total = %v 与行数 %d 不一致", obj["total"], len(raw))
	}
	available := 0
	for _, item := range raw {
		row, _ := item.(map[string]any)
		if row == nil {
			t.Fatalf("collectors 行不是对象：%#v", item)
		}
		for _, key := range []string{"name", "mode", "interval", "available"} {
			if _, exists := row[key]; !exists {
				t.Fatalf("通道行缺少 %q：%v", key, row)
			}
		}
		if row["available"] == true {
			available++
		} else if row["reason"] == "" || row["reason"] == nil {
			t.Fatalf("不可用通道 %v 必须带 reason（不许只说『不可用』）", row["name"])
		}
	}
	if got, _ := obj["available"].(float64); int(got) != available {
		t.Fatalf("available 汇总 = %v，逐行计数 = %d", obj["available"], available)
	}
}

// TestSelfTestRejectsGetWithoutCSRFHeader —— 这里不设写操作语义，GET 也允许；
// 但带上 wrong method 之外的路径不该被 selftest 吞掉（防路由前缀误匹配）。
func TestSelfTestDoesNotSwallowLookalikePaths(t *testing.T) {
	f := newFixture(t, nil)
	code, _ := f.get(t, "/api/selftest-not-really")
	if code != http.StatusNotFound {
		t.Fatalf("GET /api/selftest-not-really = %d，期望 404（前缀不能被吞）", code)
	}
}

func firstN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

var _ = json.Marshal // 保持 encoding/json 依赖在未使用分支也不会报错
