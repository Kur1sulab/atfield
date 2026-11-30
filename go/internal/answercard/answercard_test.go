package answercard

import (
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
	if strings.Contains(strings.ToLower(md), "风险分") || strings.Contains(strings.ToLower(md), "健康分") {
		t.Fatalf("forbidden score wording in markdown: %s", md)
	}
}

func TestSafeTextRedactsCredentialShapedValues(t *testing.T) {
	got := SafeText("token=secret-value Authorization: Bearer abc123")
	if strings.Contains(got, "secret-value") || strings.Contains(got, "abc123") {
		t.Fatalf("credential leaked: %q", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Fatalf("redaction marker missing: %q", got)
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
