package answercard

import (
	"sort"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

// FromStore 用存储里已有的真实记录构建一张答题卡（历史回放口径）。
//
// 与一次真实 Probe 运行不同，这里没有「采集器当前是否可用」的结论：只把
// 数据里确实出现过事件的 source 投影成观测通道，缺失的必需通道会老实变成
// 盲区。绝不把「没有事件」翻成「全部可用」——那是两张完全不同的卡。
//
// 供 Web 入口（/api/answer、/api/report.md）与 CLI（--answer）共用，
// 保证同一份数据在终端和浏览器里读出同一张卡。
func FromStore(st *store.Store, generatedAt time.Time, host, platform string) Card {
	if generatedAt.IsZero() {
		generatedAt = time.Now()
	}
	if st == nil {
		return Build(Input{Host: host, Platform: platform, GeneratedAt: generatedAt})
	}
	events := st.SnapshotEvents(store.DefaultMaxEvents, "", "", "")
	findings := st.SnapshotFindings(store.DefaultMaxFindings, "")

	counts := make(map[string]int, len(events))
	for _, event := range events {
		if event.Source == "" {
			continue
		}
		counts[event.Source]++
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	observations := make([]CollectorObservation, 0, len(names))
	for _, name := range names {
		observations = append(observations, CollectorObservation{
			Name: name, Probed: true, Available: true, Runs: 1,
		})
	}
	return Build(Input{
		Host:        host,
		Platform:    platform,
		GeneratedAt: generatedAt,
		Collectors:  observations,
		Events:      events,
		Findings:    findings,
	})
}
