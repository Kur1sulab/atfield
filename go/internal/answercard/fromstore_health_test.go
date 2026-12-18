package answercard

import (
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/blindspot"
	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

func healthyCollectorStatuses() []store.CollectorStatus {
	return []store.CollectorStatus{
		{Name: "process", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "integrity", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "persistence", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "network", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "session", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "authlog", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "logstream", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "privileged", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
	}
}

func overrideStatus(rows []store.CollectorStatus, override store.CollectorStatus) []store.CollectorStatus {
	out := make([]store.CollectorStatus, 0, len(rows)+1)
	replaced := false
	for _, row := range rows {
		if row.Name == override.Name {
			out = append(out, override)
			replaced = true
			continue
		}
		out = append(out, row)
	}
	if !replaced {
		out = append(out, override)
	}
	return out
}

func withoutStatus(rows []store.CollectorStatus, name string) []store.CollectorStatus {
	out := make([]store.CollectorStatus, 0, len(rows))
	for _, row := range rows {
		if row.Name != name {
			out = append(out, row)
		}
	}
	return out
}

func newMetaStore(t *testing.T, rows []store.CollectorStatus) *store.Store {
	t.Helper()
	st, err := store.New(store.Config{MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	st.SaveCollectorStatus(rows)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// FromStore 必须读 store.Meta().Collectors 的健康状态，而不是把每个通道
// 固定成 Probed=true / Available=true。全部通道健康 + 零事件 => 每堵墙
// 都是 unchanged / zero_signal，且结论不是守住。
func TestFromStoreUsesCollectorHealthForZeroSignal(t *testing.T) {
	st := newMetaStore(t, healthyCollectorStatuses())
	card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")
	inquiries := decodeInquiries(t, card)
	if len(inquiries) != len(card.Walls) {
		t.Fatalf("健康通道零信号应有 %d 条问询，实际 %d：%+v", len(card.Walls), len(inquiries), inquiries)
	}
	for _, inq := range inquiries {
		if inq.Reason != "unchanged" || inq.EvidenceState != "zero_signal" {
			t.Fatalf("健康通道零信号必须为 unchanged/zero_signal：%+v", inq)
		}
	}
	if card.Conclusion == ConclusionCanSayGuarded {
		t.Fatalf("FromStore 零信号不得写守住：%s", card.Conclusion)
	}
	wantStep := blindspot.Unchanged(model.WallProcess).NextProbe
	if len(card.NextSteps) == 0 || card.NextSteps[0] != wantStep {
		t.Fatalf("零信号下一步探测应与 Unchanged.NextProbe 一致：%+v / %q", card.NextSteps, wantStep)
	}
	md := card.Markdown()
	if strings.Contains(md, "未登记盲区") {
		t.Fatalf("零信号 Markdown 不得同时写「未登记盲区」并列出问询：\n%s", md)
	}
	for _, inq := range inquiries {
		if !strings.Contains(md, inq.NextProbe) {
			t.Fatalf("Markdown 缺少 next_probe %q:\n%s", inq.NextProbe, md)
		}
	}
	if !strings.Contains(md, "1. "+wantStep) {
		t.Fatalf("Markdown 下一步应使用 Unchanged.NextProbe %q:\n%s", wantStep, md)
	}
}

// 真实 meta 健康状态：authlog 报权限不足、logstream 报超时、privileged 缺失，
// 其余健康；应同时产生 permission_denied / timeout / collection_missing /
// unchanged 四类问询（不再全部 collection_missing）。
func TestFromStoreHealthCarriesPermissionTimeoutAndUnchanged(t *testing.T) {
	rows := healthyCollectorStatuses()
	rows = overrideStatus(rows, store.CollectorStatus{Name: "authlog", Runs: 2, Errors: 1, LastError: "需要 root 权限"})
	rows = overrideStatus(rows, store.CollectorStatus{Name: "logstream", Runs: 2, Errors: 1, LastError: "自检超时（8s）"})
	rows = withoutStatus(rows, "privileged")
	st := newMetaStore(t, rows)
	card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")
	inquiries := decodeInquiries(t, card)

	has := func(wall, reason, state string) bool {
		for _, inq := range inquiries {
			if inq.Wall == wall && inq.Reason == reason && inq.EvidenceState == state {
				return true
			}
		}
		return false
	}
	for _, want := range []struct{ wall, reason, state string }{
		{"file", "unchanged", "zero_signal"},
		{"credentials", "permission_denied", "blocked"},
		{"signal", "timeout", "timed_out"},
		{"signal", "collection_missing", "missing"},
	} {
		if !has(want.wall, want.reason, want.state) {
			t.Fatalf("缺少 %s/%s/%s 问询：%+v", want.wall, want.reason, want.state, inquiries)
		}
	}
	for _, inq := range inquiries {
		if inq.Reason == "collection_missing" && inq.Wall == "file" {
			t.Fatalf("file 墙采集器健康且无事件，应保持 unchanged 而不是 collection_missing：%+v", inquiries)
		}
	}
}

// 历史 events.jsonl 的 Source 只能证明「曾经跑过」；当前 meta 行明确不可用
// （Runs==0 或 Available=false）时必须以 meta 为准，不能被旧事件抬成可用。
func TestHistoricalEventSourceCannotOverrideUnavailableMeta(t *testing.T) {
	cases := []struct {
		name string
		row  store.CollectorStatus
	}{
		{
			name: "runs_zero_no_reason",
			row:  store.CollectorStatus{Name: "privileged", Runs: 0, LastTS: 1700000000},
		},
		{
			name: "runs_zero_with_error",
			row: store.CollectorStatus{
				Name: "privileged", Runs: 0, Errors: 1,
				LastError: "系统无 /usr/bin/eslogger（EndpointSecurity 订阅需要 macOS 11+）",
				LastTS:    1700000000,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.New(store.Config{MemoryOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.AddEvents([]model.Event{{
				Kind: "priv.escalate", Source: "privileged", TS: 1699999000, Severity: "high", EID: "old-priv",
			}}); err != nil {
				t.Fatal(err)
			}
			rows := append(withoutStatus(healthyCollectorStatuses(), "privileged"), tc.row)
			st.SaveCollectorStatus(rows)

			card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")
			inquiries := decodeInquiries(t, card)
			found := false
			for _, inq := range inquiries {
				if inq.Wall != "signal" || inq.Collector != "privileged" {
					continue
				}
				found = true
				if inq.Reason != "collection_missing" || inq.EvidenceState != "missing" {
					t.Fatalf("当前不可用 privileged 被历史事件误分类：%+v", inq)
				}
			}
			if !found {
				t.Fatalf("历史事件掩盖了当前不可用的 privileged，答题卡缺少该通道盲区问询：%+v", inquiries)
			}
		})
	}
}

// meta 完全缺失该通道时，历史事件的 Source 仍作为兼容回退。
func TestHistoricalEventSourceIsCompatFallbackOnlyWhenMetaLacksChannel(t *testing.T) {
	st, err := store.New(store.Config{MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.AddEvents([]model.Event{{
		Kind: "priv.escalate", Source: "privileged", TS: 1699999000, Severity: "high", EID: "old-priv",
	}}); err != nil {
		t.Fatal(err)
	}
	st.SaveCollectorStatus(withoutStatus(healthyCollectorStatuses(), "privileged"))

	card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")
	for _, inq := range decodeInquiries(t, card) {
		if inq.Collector == "privileged" {
			t.Fatalf("meta 完全缺失该通道时历史事件应作为兼容回退，不应报盲区：%+v", inq)
		}
	}
}

// legacy Blindspot.Type 必须从同一个规范化 reason 派生，不能 timeout 既是
// collection_uncovered 又算 timeout，或 permission 与 timeout 互相打架。
func TestLegacyBlindspotTypeDerivedFromInquiryReason(t *testing.T) {
	collectors := withCollector(fullCollectors(), CollectorObservation{
		Name: "authlog", Probed: true, Available: false, Reason: "需要 root 权限",
	})
	collectors = withCollector(collectors, CollectorObservation{
		Name: "logstream", Probed: true, Available: false, Reason: "自检超时（8s）",
	})
	collectors = withCollector(collectors, CollectorObservation{
		Name: "network", Probed: true, Available: true, Runs: 0, Reason: "采集未运行",
	})
	collectors = withoutCollector(collectors, "persistence")
	card := Build(Input{GeneratedAt: time.Unix(1700000000, 0), Collectors: collectors})
	inquiries := decodeInquiries(t, card)

	wantType := map[string]model.BlindspotType{
		"permission_denied":  model.BlindspotPermissionInsufficient,
		"timeout":            model.BlindspotObservationIncomplete,
		"collection_missing": model.BlindspotCollectionUncovered,
	}
	for _, inq := range inquiries {
		want, ok := wantType[inq.Reason]
		if !ok {
			continue
		}
		found := false
		for _, b := range card.Blindspots {
			if string(b.Wall) == inq.Wall && b.Type == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s 的 legacy Blindspot 缺少与 reason=%q 匹配的 type=%q；blindspots=%+v inquiries=%+v",
				inq.Wall, inq.Reason, want, card.Blindspots, inquiries)
		}
	}
	// 特别钉住：timeout 不得落成 collection_uncovered，permission 不得超过权限类型。
	for _, b := range card.Blindspots {
		if b.Wall == model.WallSignal && b.Type == model.BlindspotCollectionUncovered {
			t.Fatalf("信号墙超时盲区被标成 collection_uncovered，和 inquiry timeout 打架：%+v", card.Blindspots)
		}
	}
}
