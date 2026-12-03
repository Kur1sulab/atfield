package answercard

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

func TestBuildKeepsFourWallStatesDistinctAndSilentIsNotGuarded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	pid := 42
	card := Build(Input{
		Host:        "test-host",
		GeneratedAt: now,
		Collectors: []CollectorObservation{
			{Name: "process", Probed: true, Available: true, Runs: 1},
			{Name: "integrity", Probed: true, Available: true, Runs: 1},
			{Name: "persistence", Probed: true, Available: true, Runs: 1},
			{Name: "network", Probed: true, Available: true, Runs: 1},
			{Name: "session", Probed: true, Available: true, Runs: 1},
			{Name: "authlog", Probed: true, Available: true, Runs: 1},
			{Name: "logstream", Probed: true, Available: true, Runs: 1},
			{Name: "privileged", Probed: true, Available: true, Runs: 1},
		},
		Events: []model.Event{
			{Kind: "network.connection", Source: "network", TS: float64(now.Unix()), Severity: "high", EID: "e1", PID: &pid},
			{Kind: "file.write", Source: "integrity", TS: float64(now.Unix()), Severity: "info", EID: "e2"},
		},
	})
	states := map[model.WallState]bool{}
	for _, wall := range card.Walls {
		states[wall.State] = true
	}
	if !states[model.WallStateVolatile] {
		t.Fatalf("network evidence should be volatile: %+v", card.Walls)
	}
	if !states[model.WallStateSilent] {
		t.Fatalf("a wall without evidence must remain silent: %+v", card.Walls)
	}
	if states[model.WallStateGuarded] && states[model.WallStateSilent] {
		// This is allowed across different walls; the assertion below is the
		// important semantic guarantee for a single wall.
		for _, wall := range card.Walls {
			if wall.State == model.WallStateSilent && wall.Reason == "所需采集器已运行，当前窗口未见该墙事件" {
				t.Fatalf("silent wall was promoted to guarded: %+v", wall)
			}
		}
	}
	if card.Conclusion != ConclusionInsufficient {
		t.Fatalf("mixed evidence and coverage gaps should be insufficient: %q", card.Conclusion)
	}
}

func TestMarkdownHasFixedFourSectionsAndBlindspots(t *testing.T) {
	card := Build(Input{
		Host:        "host",
		GeneratedAt: time.Unix(1700000000, 0),
		Collectors: []CollectorObservation{
			{Name: "authlog", Probed: true, Available: false, Reason: "需要 root"},
		},
	})
	md := card.Markdown()
	sections := []string{"## 结论", "## 证据", "## 未知", "## 下一步"}
	last := -1
	for _, section := range sections {
		idx := strings.Index(md, section)
		if idx < 0 || idx <= last {
			t.Fatalf("sections not ordered or missing: %q\n%s", section, md)
		}
		last = idx
	}
	if !strings.Contains(md, "权限不足") {
		t.Fatalf("blindspot type missing from markdown: %s", md)
	}
	start := strings.Index(md, "<section data-blindspot>")
	end := strings.Index(md, "</section>")
	if start < 0 || end <= start || !strings.Contains(md[start:end], "## 未知") || !strings.Contains(md[start:end], "权限不足") {
		t.Fatalf("盲区必须有独立 section 和稳定标记:\n%s", md)
	}
	if strings.Contains(strings.ToLower(md), "风险分") || strings.Contains(strings.ToLower(md), "健康分") {
		t.Fatalf("forbidden score wording in markdown: %s", md)
	}
}

func TestSafeTextRedactsCredentialShapedValues(t *testing.T) {
	got := SafeText("token=secret-value Authorization: Bearer ***")
	if strings.Contains(got, "secret-value") || strings.Contains(got, "abc123") {
		t.Fatalf("credential leaked: %q", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Fatalf("redaction marker missing: %q", got)
	}
}

func TestEvidenceCarriesEventSourcePathAndLine(t *testing.T) {
	card := Build(Input{
		GeneratedAt: time.Unix(1700000060, 0),
		Events: []model.Event{{
			Kind: "file.write", Source: "integrity", EID: "evt-source", TS: 1700000000,
			SourceFile: "/var/log/atfield.log", SourceLine: 27,
		}},
	})
	if len(card.Evidence) != 1 {
		t.Fatalf("expected one evidence row, got %+v", card.Evidence)
	}
	row := card.Evidence[0]
	if row.Ref != "event:evt-source" || row.EventID != "evt-source" || row.SourceFile != "/var/log/atfield.log" || row.SourceLine != 27 {
		t.Fatalf("evidence lost event id/file/line provenance: %+v", row)
	}
	md := card.Markdown()
	if !strings.Contains(md, "事件 id `evt-source`") || !strings.Contains(md, "文件 `/var/log/atfield.log` 第 27 行") {
		t.Fatalf("Markdown 缺少事件/文件/行来源: %s", md)
	}
}

// 正面校验记录可以把一堵墙推到守住，而且不能被同时算成一条「痕迹」——
// 否则它先命中 volatile 分支，守住永远推不出来。
func TestGuardProofPromotesOnlyItsOwnWallToGuarded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	card := Build(Input{
		Host:        "test-host",
		GeneratedAt: now,
		Collectors: []CollectorObservation{
			{Name: "process", Probed: true, Available: true, Runs: 1},
			{Name: "integrity", Probed: true, Available: true, Runs: 1},
			{Name: "persistence", Probed: true, Available: true, Runs: 1},
			{Name: "network", Probed: true, Available: true, Runs: 1},
			{Name: "session", Probed: true, Available: true, Runs: 1},
			{Name: "authlog", Probed: true, Available: true, Runs: 1},
			{Name: "logstream", Probed: true, Available: true, Runs: 1},
			{Name: "privileged", Probed: true, Available: true, Runs: 1},
		},
		Events: []model.Event{
			{Kind: "check_ok", Source: "integrity", TS: float64(now.Unix()), Severity: "info", EID: "p1"},
		},
	})

	var fileWall *Wall
	silent := 0
	for i := range card.Walls {
		w := &card.Walls[i]
		if w.Kind == model.WallFile {
			fileWall = w
		}
		if w.State == model.WallStateSilent {
			silent++
		}
	}
	if fileWall == nil || fileWall.State != model.WallStateGuarded {
		t.Fatalf("有正面校验记录的文件墙应为 guarded: %+v", card.Walls)
	}
	if silent != len(card.Walls)-1 {
		t.Errorf("其余 %d 堵墙零信号都应为 silent，实际 silent=%d: %+v", len(card.Walls)-1, silent, card.Walls)
	}
	// 还有静默墙时，整体不许说「守住」。
	if card.Conclusion == ConclusionCanSayGuarded {
		t.Errorf("存在静默墙时不得给出可守住的结论: %+v", card.Conclusion)
	}
}

// 零信号 + 覆盖齐全：必须是静默且结论不足，绝不能是守住。
func TestZeroSignalIsSilentNotGuarded(t *testing.T) {
	now := time.Unix(1700000000, 0)
	card := Build(Input{
		Host:        "h",
		GeneratedAt: now,
		Collectors: []CollectorObservation{
			{Name: "process", Probed: true, Available: true, Runs: 1},
			{Name: "integrity", Probed: true, Available: true, Runs: 1},
			{Name: "persistence", Probed: true, Available: true, Runs: 1},
			{Name: "network", Probed: true, Available: true, Runs: 1},
			{Name: "session", Probed: true, Available: true, Runs: 1},
			{Name: "authlog", Probed: true, Available: true, Runs: 1},
			{Name: "logstream", Probed: true, Available: true, Runs: 1},
			{Name: "privileged", Probed: true, Available: true, Runs: 1},
		},
	})
	for _, w := range card.Walls {
		if w.State != model.WallStateSilent {
			t.Errorf("零信号墙 %s 应为 silent，实际 %s（%s）", w.Kind, w.State, w.Reason)
		}
	}
	if card.Conclusion == ConclusionCanSayGuarded {
		t.Error("零信号不得给出可守住的结论")
	}
}

func TestEvidenceSummaryCompleteWindow(t *testing.T) {
	const ts = 1700000000
	now := time.Unix(ts+60, 0)
	t.Run("empty", func(t *testing.T) {
		card := Build(Input{GeneratedAt: now, Findings: []*model.Finding{nil}})
		checkEvidenceSummary(t, card, 0, 0)
		if !strings.Contains(card.Markdown(), "当前窗口没有可引用痕迹") {
			t.Error("空证据应保留空态说明")
		}
	})
	t.Run("under_limit", func(t *testing.T) {
		card := Build(Input{
			GeneratedAt: now,
			Events:      []model.Event{{Kind: "process.observe", EID: "later", TS: ts + 1, Severity: "info"}},
			Findings:    []*model.Finding{nil, {ID: "earlier", RuleID: "process.observe", LastTS: ts, Count: 12}},
		})
		checkEvidenceSummary(t, card, 2, 2)
		if len(card.Evidence) != 2 || card.Evidence[0].Ref != "finding:earlier" || card.Evidence[1].Ref != "event:later" {
			t.Fatalf("未超限时应完整保留事件和告警引用，按时间展示: %+v", card.Evidence)
		}
	})
	t.Run("at_limit", func(t *testing.T) {
		card := Build(Input{GeneratedAt: now, Events: networkFixture(ts, 50)})
		checkEvidenceSummary(t, card, 50, 50)
	})
}

func TestEvidenceOverflowKeepsWallBases(t *testing.T) {
	const ts = 1700000000
	const private = "synthetic-private-payload"
	events := append(networkFixture(ts, 51),
		model.Event{Kind: "process.observe", EID: "ordinary-before", TS: ts - 12, Severity: "high"},
		model.Event{Kind: "process.alert", EID: "breach-event", TS: ts - 11, Severity: "critical", Cmdline: private},
		model.Event{Kind: "fileless.observe", Source: "process", EID: "other-breach", TS: ts - 10, Severity: "low"},
		model.Event{Kind: "process.observe", EID: "ordinary-after", TS: ts - 9, Severity: "high"},
		model.Event{Kind: "integrity.verify", EID: "guard-proof", TS: ts - 8, Severity: "critical", Subject: map[string]any{"verdict": "ok", "detail": private}},
		model.Event{Kind: "signal.observe", EID: "signal-representative", TS: ts - 7, Severity: "info"},
		model.Event{Kind: "process.observe", EID: "ordinary-recent", TS: ts + 51, Severity: "high"},
	)
	finding := &model.Finding{
		ID: "breach-finding", RuleID: "cred.setuid.synthetic", Severity: "low", LastTS: ts - 6, Count: 8,
		Actor: private, Detail: private, EventID: "missing-source-event",
	}
	card := Build(Input{
		GeneratedAt: time.Unix(ts+60, 0),
		Events:      events,
		Findings:    []*model.Finding{finding, nil},
		Collectors: []CollectorObservation{
			{Name: "integrity", Probed: true, Available: true, Runs: 1},
			{Name: "persistence", Probed: true, Available: true, Runs: 1},
		},
	})
	if card.Conclusion != ConclusionCannotSayGuarded {
		t.Errorf("证据截取不得影响结论: %s", card.Conclusion)
	}
	for _, wall := range card.Walls {
		if wall.Kind == model.WallFile && wall.State != model.WallStateGuarded {
			t.Errorf("正面校验记录不得因严重度被算作穿透: %+v", wall)
		}
	}

	allowed := map[string]bool{"finding:breach-finding": true}
	for _, event := range events {
		allowed["event:"+event.EID] = true
	}
	visible := map[string]bool{}
	breachRefs := map[string]bool{"event:breach-event": true, "event:other-breach": true, "finding:breach-finding": true}
	for i, e := range card.Evidence {
		if !allowed[e.Ref] || visible[e.Ref] {
			t.Errorf("展示了不存在或重复的引用: %s", e.Ref)
		}
		visible[e.Ref] = true
		if i > 0 && e.At.Before(card.Evidence[i-1].At) {
			t.Errorf("第 %d 条证据打乱了时间顺序", i)
		}
		if strings.Contains(e.What, "符合穿透判据") != breachRefs[e.Ref] {
			t.Errorf("引用 %s 未正确区分穿透依据与普通记录", e.Ref)
		}
		if e.Ref == "event:guard-proof" && !strings.Contains(e.What, "正面校验记录") {
			t.Error("回执应说明守住引用是正面校验记录")
		}
	}
	for _, ref := range []string{"event:breach-event", "event:other-breach", "finding:breach-finding", "event:guard-proof", "event:signal-representative", "event:network-50", "event:ordinary-recent"} {
		if !visible[ref] {
			t.Errorf("超限时丢失应展示的引用 %s", ref)
		}
	}
	for _, ref := range []string{"event:ordinary-before", "event:ordinary-after", "event:network-00"} {
		if visible[ref] {
			t.Errorf("普通痕迹 %s 不应挤掉真正的穿透依据或较新补足项", ref)
		}
	}
	encoded := checkEvidenceSummary(t, card, 59, 50)
	md := card.Markdown()
	if !strings.Contains(md, "全量判定") || !strings.Contains(md, "代表引用") {
		t.Error("超限的 Markdown 必须说明结论和展示的不同口径")
	}
	if !strings.Contains(md, "`event:breach-event`") || !strings.Contains(md, "`finding:breach-finding`") {
		t.Error("Markdown 必须显示留下的关键引用")
	}
	for _, output := range []string{encoded, md} {
		if strings.Contains(output, private) || strings.Contains(output, "missing-source-event") {
			t.Error("回执不应暴露原始字段或伪造来源引用")
		}
	}
}

func TestEvidenceOverflowKeepsOtherWallsDuringBreachFlood(t *testing.T) {
	const ts = 1700000000
	events := networkFixture(ts, 51)
	for i := range events {
		events[i].Severity = "critical"
	}
	events = append(events, model.Event{Kind: "signal.observe", EID: "other-wall", TS: ts - 1, Severity: "info"})
	card := Build(Input{GeneratedAt: time.Unix(ts+60, 0), Events: events})
	if len(card.Evidence) != 50 || card.Evidence[0].Ref != "event:other-wall" || card.Evidence[49].Ref != "event:network-50" {
		t.Error("大量单墙穿透依据不应挤掉有证据的其他墙")
	}
}

func networkFixture(start float64, n int) []model.Event {
	events := make([]model.Event, n)
	for i := range events {
		events[i] = model.Event{
			Kind: "network.connection", Source: "network", TS: start + float64(i), Severity: "info", EID: fmt.Sprintf("network-%02d", i),
		}
	}
	return events
}

func checkEvidenceSummary(t *testing.T, card Card, total, displayed int) string {
	t.Helper()
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatalf("JSON 序列化失败: %v", err)
	}
	var receipt struct {
		Evidence []Evidence     `json:"evidence"`
		Summary  map[string]int `json:"evidence_summary"`
	}
	if err := json.Unmarshal(encoded, &receipt); err != nil {
		t.Fatalf("JSON 证据结构错误: %v", err)
	}
	if receipt.Evidence == nil || len(receipt.Evidence) != displayed {
		t.Errorf("JSON 证据应为包含 %d 条的数组，实际 %d 条（nil=%t）", displayed, len(receipt.Evidence), receipt.Evidence == nil)
	}
	undisplayed := total - displayed
	want := map[string]int{"total": total, "displayed": displayed, "undisplayed": undisplayed}
	for key, count := range want {
		if got, ok := receipt.Summary[key]; !ok || got != count {
			t.Errorf("JSON 证据摘要 = %v，期望 %v", receipt.Summary, want)
			break
		}
	}
	if want := fmt.Sprintf("总计 %d 条；显示 %d 条；未显示 %d 条", total, displayed, undisplayed); !strings.Contains(card.Markdown(), want) {
		t.Errorf("Markdown 缺少证据摘要 %q", want)
	}
	return string(encoded)
}
