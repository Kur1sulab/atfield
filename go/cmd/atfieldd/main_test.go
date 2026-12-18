package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/api"
	"github.com/Kur1sulab/atfield/go/internal/blindspot"
	"github.com/Kur1sulab/atfield/go/internal/collector"
	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

func writeEventLog(t *testing.T, dir string, events []model.Event) string {
	t.Helper()
	eventsPath := filepath.Join(dir, store.FileEvents)
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		row, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(row, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return eventsPath
}

func TestHistoricalAnswerCardUsesPersistedEventsAndProvenance(t *testing.T) {
	dir := t.TempDir()
	eventsPath := writeEventLog(t, dir, []model.Event{
		{Kind: "process.suspicious", Source: "process", TS: 1700000000, Severity: "medium", EID: "persisted-process"},
		{Kind: "net.connect", Source: "network", TS: 1700000001, Severity: "info", EID: "persisted-network"},
	})

	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	card := buildHistoricalAnswerCard(st, time.Unix(1700000060, 0), "test-host", "darwin")
	if card.EvidenceSummary.Total != 2 || len(card.Evidence) != 2 {
		t.Fatalf("历史事件没有完整进入答题卡: summary=%+v evidence=%+v", card.EvidenceSummary, card.Evidence)
	}
	md := card.Markdown()
	for _, want := range []string{
		"persisted-process",
		"persisted-network",
		"事件 id `persisted-process`",
		"文件 `" + eventsPath + "` 第 1 行",
		"<section data-blindspot>",
		"## 未知",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("历史答题卡缺少真实来源 %q:\n%s", want, md)
		}
	}
	if card.Conclusion == "能说守住" {
		t.Fatalf("存在覆盖盲区时不得声称守住: %+v", card)
	}
}

// 三条 Go 表面（GET /api/answer、GET /api/report.md、CLI --answer 的
// 历史卡构建器）必须给出同一组 BlindspotInquiry 字段；任何一端重算都会对不上。
func TestBlindspotInquiryParityAcrossThreeGoSurfaces(t *testing.T) {
	dir := t.TempDir()
	writeEventLog(t, dir, []model.Event{
		{Kind: "process.suspicious", Source: "process", TS: 1700000000, Severity: "medium", EID: "persisted-process"},
		{Kind: "net.connect", Source: "network", TS: 1700000001, Severity: "info", EID: "persisted-network"},
	})
	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Unix(1700000060, 0)
	srv := api.New(api.Config{
		Store: st, Host: "test-host", Version: "test-1.0",
		Now: func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/answer")
	if err != nil {
		t.Fatal(err)
	}
	answerBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/answer=%d body=%s", resp.StatusCode, answerBody)
	}
	var envelope struct {
		Card map[string]any `json:"card"`
	}
	if err := json.Unmarshal(answerBody, &envelope); err != nil {
		t.Fatalf("/api/answer 非 JSON: %v", err)
	}

	resp, err = http.Get(ts.URL + "/api/report.md")
	if err != nil {
		t.Fatal(err)
	}
	markdownBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/report.md=%d body=%s", resp.StatusCode, markdownBody)
	}
	apiMarkdown := string(markdownBody)

	cliCard := buildHistoricalAnswerCard(st, now, "test-host", collector.Platform)
	cliRaw, err := json.Marshal(cliCard)
	if err != nil {
		t.Fatal(err)
	}
	var cliMap map[string]any
	if err := json.Unmarshal(cliRaw, &cliMap); err != nil {
		t.Fatal(err)
	}
	cliMarkdown := cliCard.Markdown()

	apiInquiries, apiOK := envelope.Card["blindspot_inquiries"].([]any)
	cliInquiries, cliOK := cliMap["blindspot_inquiries"].([]any)
	if !apiOK || len(apiInquiries) == 0 {
		t.Fatalf("/api/answer 缺少非空 blindspot_inquiries：card=%v", envelope.Card)
	}
	if !cliOK || len(cliInquiries) == 0 {
		t.Fatalf("CLI 历史答题卡缺少非空 blindspot_inquiries：%s", cliRaw)
	}
	if !reflect.DeepEqual(apiInquiries, cliInquiries) {
		t.Fatalf("三端问询不一致\n/api/answer=%v\nCLI=%v", apiInquiries, cliInquiries)
	}
	for _, item := range apiInquiries {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("问询项不是对象：%#v", item)
		}
		for _, key := range []string{"wall", "reason", "impact", "next_probe", "evidence_state"} {
			value, ok := row[key].(string)
			if !ok || value == "" {
				t.Fatalf("问询项缺少字段 %s：%v", key, row)
			}
			if key == "wall" {
				continue
			}
			if !strings.Contains(apiMarkdown, value) || !strings.Contains(cliMarkdown, value) {
				t.Fatalf("Markdown 未暴露字段 %s=%q\n/api/report.md=%s\nCLI=%s", key, value, apiMarkdown, cliMarkdown)
			}
		}
	}
	if apiMarkdown != cliMarkdown {
		t.Fatalf("/api/report.md 与 CLI --answer Markdown 不一致\n/api=%s\nCLI=%s", apiMarkdown, cliMarkdown)
	}
	t.Logf("api_inquiries=%d cli_inquiries=%d md_bytes=%d inquiries=%s",
		len(apiInquiries), len(cliInquiries), len(apiMarkdown), mustJSON(apiInquiries))
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// --answer 的真实写文件路径（writeHistoricalAnswerCard）必须把同一组盲区问询
// 字段写进 Markdown 回执，而不是只存在于模型结构里。
func TestHistoricalAnswerCLIWriterIncludesBlindspotInquiries(t *testing.T) {
	dir := t.TempDir()
	writeEventLog(t, dir, []model.Event{
		{Kind: "process.suspicious", Source: "process", TS: 1700000000, Severity: "medium", EID: "cli-process"},
	})
	out := filepath.Join(t.TempDir(), "answer.md")
	if err := writeHistoricalAnswerCard(dir, out); err != nil {
		t.Fatalf("writeHistoricalAnswerCard: %v", err)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		"# 心之壁 · 应急答题卡", "盲区问询（BlindspotInquiry）",
		"原因 `collection_missing`", "证据状态 `missing`", "影响：", "下一步探测：",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("CLI --answer 输出缺少 %q:\n%s", want, text)
		}
	}
}

func blindspotSection(md string) string {
	const startMark, endMark = "<section data-blindspot>", "</section>"
	start := strings.Index(md, startMark)
	end := strings.Index(md, endMark)
	if start < 0 || end < start {
		return ""
	}
	return md[start : end+len(endMark)]
}

// 真实落盘 fixture：事件 + collector health/meta（authlog 权限不足、logstream
// 超时、privileged 缺失、其余健康）。三条 Go 表面都从这份持久化状态读出
// unchanged/zero_signal、permission_denied/blocked、timeout/timed_out、
// collection_missing/missing，并且字段逐项一致。
func TestThreeSurfaceBlindspotInquiryFromPersistedCollectorHealth(t *testing.T) {
	dir := t.TempDir()
	writeEventLog(t, dir, []model.Event{
		{Kind: "process.suspicious", Source: "process", TS: 1700000000, Severity: "medium", EID: "persisted-process"},
		{Kind: "net.connect", Source: "network", TS: 1700000001, Severity: "info", EID: "persisted-network"},
	})
	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	st.SaveCollectorStatus([]store.CollectorStatus{
		{Name: "process", Runs: 4, OkSince: 1699999900, LastTS: 1700000000},
		{Name: "integrity", Runs: 4, OkSince: 1699999900, LastTS: 1700000000},
		{Name: "persistence", Runs: 4, OkSince: 1699999900, LastTS: 1700000000},
		{Name: "network", Runs: 4, OkSince: 1699999900, LastTS: 1700000000},
		{Name: "session", Runs: 4, OkSince: 1699999900, LastTS: 1700000000},
		{Name: "authlog", Runs: 2, Errors: 1, LastError: "需要 root 权限", LastTS: 1700000000},
		{Name: "logstream", Runs: 2, Errors: 1, LastError: "自检超时（8s）", LastTS: 1700000000},
		// privileged 故意缺失 => collection_missing。
	})
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	ro, err := store.New(store.Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("只读打开 fixture: %v", err)
	}
	defer ro.Close()
	now := time.Unix(1700000060, 0)
	srv := api.New(api.Config{
		Store: ro, Host: "test-host", Version: "test-1.0",
		Now: func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/answer")
	if err != nil {
		t.Fatal(err)
	}
	answerBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/answer=%d body=%s", resp.StatusCode, answerBody)
	}
	var envelope struct {
		Card map[string]any `json:"card"`
	}
	if err := json.Unmarshal(answerBody, &envelope); err != nil {
		t.Fatal(err)
	}
	apiInquiries, ok := envelope.Card["blindspot_inquiries"].([]any)
	if !ok || len(apiInquiries) == 0 {
		t.Fatalf("/api/answer 缺少非空 blindspot_inquiries: %s", answerBody)
	}

	resp, err = http.Get(ts.URL + "/api/report.md")
	if err != nil {
		t.Fatal(err)
	}
	mdBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/report.md=%d body=%s", resp.StatusCode, mdBody)
	}
	apiMarkdown := string(mdBody)
	apiSection := blindspotSection(apiMarkdown)

	// CLI --answer 的真实写文件路径（只读打开同一个 fixture）。
	out := filepath.Join(t.TempDir(), "cli-answer.md")
	if err := writeHistoricalAnswerCard(dir, out); err != nil {
		t.Fatalf("writeHistoricalAnswerCard: %v", err)
	}
	cliBody, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	cliMarkdown := string(cliBody)
	cliSection := blindspotSection(cliMarkdown)
	if apiSection == "" || cliSection == "" {
		t.Fatalf("未知 section 缺失\napi=%s\ncli=%s", apiMarkdown, cliMarkdown)
	}
	if apiSection != cliSection {
		t.Fatalf("三端未知 section 不一致\n/api=%s\n/CLI=%s", apiSection, cliSection)
	}

	// 同一时钟下检验 CLI 历史卡模型的 JSON 与 /api/answer 完全一致。
	cliCard := buildHistoricalAnswerCard(ro, now, "test-host", collector.Platform)
	cliRaw, err := json.Marshal(cliCard)
	if err != nil {
		t.Fatal(err)
	}
	var cliMap map[string]any
	if err := json.Unmarshal(cliRaw, &cliMap); err != nil {
		t.Fatal(err)
	}
	cliInquiries, ok := cliMap["blindspot_inquiries"].([]any)
	if !ok || !reflect.DeepEqual(apiInquiries, cliInquiries) {
		t.Fatalf("三端问询 JSON 不一致\n/api=%v\nCLI=%v", apiInquiries, cliInquiries)
	}

	rows := map[string]map[string]any{}
	for _, item := range apiInquiries {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("问询项不是对象: %#v", item)
		}
		key := row["wall"].(string) + "|" + row["reason"].(string) + "|" + row["evidence_state"].(string)
		rows[key] = row
		for _, field := range []string{"impact", "next_probe"} {
			value, _ := row[field].(string)
			if value == "" {
				t.Fatalf("问询缺少 %s: %v", field, row)
			}
			if !strings.Contains(apiSection, value) || !strings.Contains(cliSection, value) {
				t.Fatalf("Markdown 未知 section 未暴露 %s=%q：\napi=%s\ncli=%s", field, value, apiSection, cliSection)
			}
		}
	}
	for _, want := range []string{
		"file|unchanged|zero_signal",
		"credentials|permission_denied|blocked",
		"signal|timeout|timed_out",
		"signal|collection_missing|missing",
	} {
		if rows[want] == nil {
			t.Fatalf("fixture 缺少期望问询 %s；实际 %v", want, rows)
		}
	}
	t.Logf("api=%d cli=%d section_equal=true inquiries=%s", len(apiInquiries), len(cliInquiries), mustJSON(apiInquiries))
}

// --now（现场采集，不走 store）也走同一 answercard.Build/Markdown，产生同样的
// BlindspotInquiry Markdown 段；R7 文档据此把它标为同一契约的现场变体。
func TestLiveNowAnswerCardEmitsBlindspotInquiries(t *testing.T) {
	allNames := []string{"process", "integrity", "persistence", "network", "session", "authlog", "logstream", "privileged"}
	t.Run("zero_signal_unchanged", func(t *testing.T) {
		fakes := make([]collector.Collector, 0, len(allNames))
		for _, name := range allNames {
			fakes = append(fakes, newFakeCollector(name, nil, nil))
		}
		out := filepath.Join(t.TempDir(), "now.md")
		if err := writeAnswerCard(context.Background(), fakes, out); err != nil {
			t.Fatalf("writeAnswerCard: %v", err)
		}
		body, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		md := string(body)
		wantNext := blindspot.Unchanged(model.WallProcess).NextProbe
		for _, want := range []string{
			"盲区问询（BlindspotInquiry）", "原因 `unchanged`", "证据状态 `zero_signal`",
			"下一步探测：" + wantNext, "1. " + wantNext,
		} {
			if !strings.Contains(md, want) {
				t.Fatalf("--now Markdown 缺少 %q:\n%s", want, md)
			}
		}
		if strings.Contains(md, "未登记盲区") {
			t.Fatalf("--now 零信号 Markdown 不得写未登记盲区:\n%s", md)
		}
	})
	t.Run("permission_and_timeout", func(t *testing.T) {
		fakes := make([]collector.Collector, 0, len(allNames))
		for _, name := range allNames {
			switch name {
			case "authlog":
				fakes = append(fakes, newFakeCollector(name, errors.New("需要 root 权限"), nil))
			case "logstream":
				fakes = append(fakes, newFakeCollector(name, nil, errors.New("自检超时（8s）")))
			default:
				fakes = append(fakes, newFakeCollector(name, nil, nil))
			}
		}
		out := filepath.Join(t.TempDir(), "now.md")
		if err := writeAnswerCard(context.Background(), fakes, out); err != nil {
			t.Fatalf("writeAnswerCard: %v", err)
		}
		body, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		md := string(body)
		for _, want := range []string{
			"原因 `permission_denied`", "证据状态 `blocked`",
			"原因 `timeout`", "证据状态 `timed_out`",
		} {
			if !strings.Contains(md, want) {
				t.Fatalf("--now Markdown 缺少 %q:\n%s", want, md)
			}
		}
	})
}

type fakeCollector struct {
	collector.Base
	events     []model.Event
	collectErr error
}

func (f *fakeCollector) Collect(context.Context) ([]model.Event, error) {
	return f.events, f.collectErr
}

func newFakeCollector(name string, probeErr, collectErr error) *fakeCollector {
	f := &fakeCollector{collectErr: collectErr}
	f.Init(name, collector.ModePoll, time.Second, func() error { return probeErr })
	return f
}

// privileged 的 missing-binary 原因（缺 eslogger）在 store-backed 与 --now
// 两个表面都必须落 collection_missing，而不是被通道名误判成 permission_denied。
func TestPrivilegedMissingBinaryParityAcrossStoreAndNow(t *testing.T) {
	allNames := []string{"process", "integrity", "persistence", "network", "session", "authlog", "logstream", "privileged"}
	missingReason := "系统无 /usr/bin/eslogger（EndpointSecurity 订阅需要 macOS 11+）"

	// store-backed：collectors.json 里 privileged 记录真实 probe 失败原因。
	dir := t.TempDir()
	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]store.CollectorStatus, 0, len(allNames))
	for _, name := range allNames {
		if name == "privileged" {
			rows = append(rows, store.CollectorStatus{Name: name, Runs: 0, Errors: 1, LastError: missingReason, LastTS: 1700000000})
			continue
		}
		rows = append(rows, store.CollectorStatus{Name: name, Runs: 4, OkSince: 1699999900, LastTS: 1700000000})
	}
	st.SaveCollectorStatus(rows)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := store.New(store.Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("只读打开: %v", err)
	}
	defer ro.Close()
	storeCard := buildHistoricalAnswerCard(ro, time.Unix(1700000060, 0), "test-host", collector.Platform)
	storeSection := blindspotSection(storeCard.Markdown())

	// --now：同一份 missing-binary 文本作为 Probe 错误。
	fakes := make([]collector.Collector, 0, len(allNames))
	for _, name := range allNames {
		if name == "privileged" {
			fakes = append(fakes, newFakeCollector(name, errors.New(missingReason), nil))
			continue
		}
		fakes = append(fakes, newFakeCollector(name, nil, nil))
	}
	out := filepath.Join(t.TempDir(), "now.md")
	if err := writeAnswerCard(context.Background(), fakes, out); err != nil {
		t.Fatalf("writeAnswerCard: %v", err)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	nowSection := blindspotSection(string(body))

	for label, section := range map[string]string{"store": storeSection, "now": nowSection} {
		if section == "" {
			t.Fatalf("%s 缺少 data-blindspot section", label)
		}
		if !strings.Contains(section, "原因 `collection_missing`") || !strings.Contains(section, "通道 `privileged`") {
			t.Fatalf("%s 缺 eslogger 应为 collection_missing：\n%s", label, section)
		}
		if strings.Contains(section, "permission_denied") {
			t.Fatalf("%s 把通道名 privileged 误判成 permission_denied：\n%s", label, section)
		}
	}
	if storeSection != nowSection {
		t.Fatalf("store-backed 与 --now 盲区问询不一致\nstore=%s\nnow=%s", storeSection, nowSection)
	}
}

// 通道名 privileged 自身不能当权限证据：meta 只给出泛化不可用（空 reason）时，
// store-backed 也必须是 collection_missing，而不是 permission_denied。
func TestPrivilegedChannelNameAloneDoesNotTriggerPermission(t *testing.T) {
	allNames := []string{"process", "integrity", "persistence", "network", "session", "authlog", "logstream", "privileged"}
	dir := t.TempDir()
	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]store.CollectorStatus, 0, len(allNames))
	for _, name := range allNames {
		if name == "privileged" {
			rows = append(rows, store.CollectorStatus{Name: name, Runs: 0, LastTS: 1700000000})
			continue
		}
		rows = append(rows, store.CollectorStatus{Name: name, Runs: 4, OkSince: 1699999900, LastTS: 1700000000})
	}
	st.SaveCollectorStatus(rows)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := store.New(store.Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("只读打开: %v", err)
	}
	defer ro.Close()
	card := buildHistoricalAnswerCard(ro, time.Unix(1700000060, 0), "test-host", collector.Platform)
	section := blindspotSection(card.Markdown())
	if section == "" {
		t.Fatalf("缺少 data-blindspot section:\n%s", card.Markdown())
	}
	if !strings.Contains(section, "原因 `collection_missing`") || !strings.Contains(section, "通道 `privileged`") {
		t.Fatalf("privileged 泛化不可用应为 collection_missing：\n%s", section)
	}
	if strings.Contains(section, "permission_denied") {
		t.Fatalf("通道名 privileged 被误判成 permission_denied：\n%s", section)
	}
}
