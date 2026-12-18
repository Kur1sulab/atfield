package answercard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/blindspot"
	"github.com/Kur1sulab/atfield/go/internal/model"
)

// inquiryView mirrors the JSON contract of BlindspotInquiry. Tests decode the
// public JSON so field names are locked, not just Go identifiers.
type inquiryView struct {
	Wall          string `json:"wall"`
	Collector     string `json:"collector,omitempty"`
	Reason        string `json:"reason"`
	Impact        string `json:"impact"`
	NextProbe     string `json:"next_probe"`
	EvidenceState string `json:"evidence_state"`
}

func fullCollectors() []CollectorObservation {
	return []CollectorObservation{
		{Name: "process", Probed: true, Available: true, Runs: 1},
		{Name: "integrity", Probed: true, Available: true, Runs: 1},
		{Name: "persistence", Probed: true, Available: true, Runs: 1},
		{Name: "network", Probed: true, Available: true, Runs: 1},
		{Name: "session", Probed: true, Available: true, Runs: 1},
		{Name: "authlog", Probed: true, Available: true, Runs: 1},
		{Name: "logstream", Probed: true, Available: true, Runs: 1},
		{Name: "privileged", Probed: true, Available: true, Runs: 1},
	}
}

func withCollector(list []CollectorObservation, override CollectorObservation) []CollectorObservation {
	out := make([]CollectorObservation, 0, len(list)+1)
	replaced := false
	for _, item := range list {
		if item.Name == override.Name {
			out = append(out, override)
			replaced = true
			continue
		}
		out = append(out, item)
	}
	if !replaced {
		out = append(out, override)
	}
	return out
}

func withoutCollector(list []CollectorObservation, name string) []CollectorObservation {
	out := make([]CollectorObservation, 0, len(list))
	for _, item := range list {
		if item.Name != name {
			out = append(out, item)
		}
	}
	return out
}

func decodeInquiries(t *testing.T, card Card) []inquiryView {
	t.Helper()
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatalf("JSON 序列化失败: %v", err)
	}
	var receipt struct {
		Inquiries []inquiryView `json:"blindspot_inquiries"`
	}
	if err := json.Unmarshal(encoded, &receipt); err != nil {
		t.Fatalf("JSON 反序列化失败: %v", err)
	}
	if receipt.Inquiries == nil {
		t.Fatalf("答复卡 JSON 缺少 blindspot_inquiries 数组: %s", encoded)
	}
	return receipt.Inquiries
}

func findInquiry(list []inquiryView, reason string) *inquiryView {
	for i := range list {
		if list[i].Reason == reason {
			return &list[i]
		}
	}
	return nil
}

func TestBlindspotInquiryNormalisesFourReasons(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cases := []struct {
		name       string
		collectors []CollectorObservation
		reason     string
		wall       string
		state      string
	}{
		{
			name: "permission_denied",
			collectors: withCollector(fullCollectors(), CollectorObservation{
				Name: "authlog", Probed: true, Available: false, Reason: "需要 root 权限",
			}),
			reason: "permission_denied", wall: "credentials", state: "blocked",
		},
		{
			name:       "collection_missing",
			collectors: withoutCollector(fullCollectors(), "persistence"),
			reason:     "collection_missing", wall: "file", state: "missing",
		},
		{
			name: "timeout",
			collectors: withCollector(fullCollectors(), CollectorObservation{
				Name: "logstream", Probed: true, Available: false, Reason: "自检超时（8s）",
			}),
			reason: "timeout", wall: "signal", state: "timed_out",
		},
		{
			name:       "unchanged",
			collectors: fullCollectors(),
			reason:     "unchanged", wall: "process", state: "zero_signal",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			card := Build(Input{GeneratedAt: now, Collectors: tc.collectors})
			inquiries := decodeInquiries(t, card)
			var hit *inquiryView
			for i := range inquiries {
				if inquiries[i].Reason == tc.reason && inquiries[i].Wall == tc.wall {
					hit = &inquiries[i]
					break
				}
			}
			if hit == nil {
				t.Fatalf("缺少 %s 类盲区问询（wall=%s）：%+v", tc.reason, tc.wall, inquiries)
			}
			if hit.Impact == "" || hit.NextProbe == "" {
				t.Fatalf("%s 必须带 impact 与 next_probe：%+v", tc.reason, hit)
			}
			if hit.EvidenceState != tc.state {
				t.Fatalf("%s evidence_state=%q，期望 %q", tc.reason, hit.EvidenceState, tc.state)
			}
		})
	}
}

// 零信号 + 覆盖齐全：每堵墙都必须是 unchanged / zero_signal，
// 结论、墙状态、Markdown 都不许写成守住。
func TestZeroSignalInquiryIsNeverGuarded(t *testing.T) {
	card := Build(Input{
		GeneratedAt: time.Unix(1700000000, 0),
		Collectors:  fullCollectors(),
	})
	inquiries := decodeInquiries(t, card)
	if len(inquiries) != len(card.Walls) {
		t.Fatalf("零信号应给每堵墙一条 unchanged 问询，实际 %d 条：%+v", len(inquiries), inquiries)
	}
	for _, inquiry := range inquiries {
		if inquiry.Reason != "unchanged" {
			t.Fatalf("零信号问询 reason=%q，期望 unchanged", inquiry.Reason)
		}
		if inquiry.EvidenceState != "zero_signal" {
			t.Fatalf("零信号证据状态=%q，期望 zero_signal", inquiry.EvidenceState)
		}
		if inquiry.Impact == "" || inquiry.NextProbe == "" {
			t.Fatalf("零信号问询缺字段：%+v", inquiry)
		}
	}
	if card.Conclusion == ConclusionCanSayGuarded {
		t.Fatalf("零信号不得给出可守住结论: %s", card.Conclusion)
	}
	for _, wall := range card.Walls {
		if wall.State == model.WallStateGuarded {
			t.Fatalf("零信号墙 %s 被写成 guarded", wall.Kind)
		}
	}
	encoded, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"guarded"`) {
		t.Fatalf("零信号卡 JSON 不得包含 guarded: %s", encoded)
	}
	md := card.Markdown()
	if strings.Contains(md, "**能说守住**") || strings.Contains(md, "证据状态 `guarded`") {
		t.Fatalf("零信号 Markdown 不得写成守住:\n%s", md)
	}
	if !strings.Contains(md, "证据状态 `zero_signal`") {
		t.Fatalf("零信号 Markdown 必须标出 zero_signal:\n%s", md)
	}
	if strings.Contains(md, "未登记盲区") {
		t.Fatalf("零信号 Markdown 不得同时写「未登记盲区」和问询列表:\n%s", md)
	}
	if !strings.Contains(md, "盲区问询（BlindspotInquiry）") {
		t.Fatalf("零信号 Markdown 必须列出 blindspot_inquiries:\n%s", md)
	}
	wantNext := blindspot.Unchanged(model.WallProcess).NextProbe
	for _, inquiry := range inquiries {
		if inquiry.Reason == "unchanged" && inquiry.NextProbe != wantNext {
			t.Fatalf("unchanged next_probe=%q，期望 Unchanged.NextProbe=%q", inquiry.NextProbe, wantNext)
		}
	}
	if len(card.NextSteps) == 0 || card.NextSteps[0] != wantNext {
		t.Fatalf("零信号 NextSteps[0]=%q，期望 %q", card.NextSteps, wantNext)
	}
	if !strings.Contains(md, "1. "+wantNext) {
		t.Fatalf("零信号 Markdown 下一步未使用 Unchanged.NextProbe %q:\n%s", wantNext, md)
	}
}

func TestBlindspotInquiryFieldsReachMarkdown(t *testing.T) {
	card := Build(Input{
		GeneratedAt: time.Unix(1700000000, 0),
		Collectors: withCollector(fullCollectors(), CollectorObservation{
			Name: "authlog", Probed: true, Available: false, Reason: "需要 root 权限",
		}),
	})
	inquiries := decodeInquiries(t, card)
	hit := findInquiry(inquiries, "permission_denied")
	if hit == nil {
		t.Fatalf("缺少 permission_denied 问询: %+v", inquiries)
	}
	md := card.Markdown()
	for _, want := range []string{
		"盲区问询", "permission_denied", "blocked",
		hit.Impact, hit.NextProbe, "影响：", "下一步探测：",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("Markdown 缺少盲区问询字段 %q:\n%s", want, md)
		}
	}
	if strings.Index(md, "## 未知") > strings.Index(md, "盲区问询") {
		t.Fatalf("盲区问询必须位于未知 section 内:\n%s", md)
	}
	if strings.Index(md, "盲区问询") > strings.Index(md, "## 下一步") {
		t.Fatalf("盲区问询必须位于下一步之前:\n%s", md)
	}
}
