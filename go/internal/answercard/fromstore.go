package answercard

import (
	"sort"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

// FromStore 用存储里已有的真实记录构建一张答题卡（历史回放口径）。
//
// 采集通道的可用性来自 store.Meta().Collectors：服务层 SaveCollectorStatus
// 把每次运行的累计状态落进 collectors.json，只读打开时由 loadCollectors
// 回填。最近一次失败（LastError 非空）即不可用，原因原样带出，由 blindspot
// 分类成 permission_denied / timeout / collection_missing；Runs>0 且无错误
// 才算可用。events.jsonl 的 source 只是 meta 里完全没有该通道时的历史兼容
// 回退——只要 meta 有这一行，就以 meta 为准（Runs==0 或 Available=false 都
// 不能被旧事件抬成可用）。没有任何记录的必需通道会老实变成盲区，绝不把
// 「没有事件」翻成「全部可用」——那是两张完全不同的卡。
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
	// 事件来源证明该通道至少成功跑过一次；collector health/meta 则给出
	// 最近一次运行是否失败（权限/超时等），两者合并而不是把全部通道
	// 固定成 Probed=true/Available=true。
	// 历史 events.jsonl 的 Source 只证明该通道「曾经跑过」，是 meta 完全
	// 缺失该通道时的兼容回退。只要 meta 有这一行，就以 meta 为准——哪怕
	// Runs==0 或 Available=false，也不能被旧事件抬成可用。
	byName := make(map[string]CollectorObservation, len(counts))
	for name := range counts {
		byName[name] = CollectorObservation{Name: name, Probed: true, Available: true, Runs: 1}
	}
	meta := st.Meta()
	if len(meta.Collectors) > 0 {
		for name, stat := range meta.Collectors {
			if name == "" {
				continue
			}
			byName[name] = observationFromStat(name, stat)
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	observations := make([]CollectorObservation, 0, len(names))
	for _, name := range names {
		observations = append(observations, byName[name])
	}
	in := Input{
		Host:        host,
		Platform:    platform,
		GeneratedAt: generatedAt,
		Collectors:  observations,
		Events:      events,
		Findings:    findings,
	}
	// 健康快照落盘状态原样投影（只读诊断）：有尝试或有错误才带上，
	// 与采集器健康分开，不影响任何通道的 Available/Reason。
	if p := meta.Persistence; p.LastAttempt > 0 || p.LastSuccess > 0 || p.LastError != "" {
		pp := p
		in.SnapshotPersistence = &pp
	}
	return Build(in)
}

// observationFromStat 把 store 的累计健康状态投影成安全观测：
// 最近一次失败（LastError 非空）就是当前不可用；失败原因沿用原文本，
// 由 blindspot 分类成 permission_denied / timeout / collection_missing。
func observationFromStat(name string, stat store.CollectorStat) CollectorObservation {
	obs := CollectorObservation{Name: name, Runs: stat.Runs}
	switch {
	case stat.LastError != "":
		obs.Probed = true
		obs.Available = false
		obs.Errors = stat.Errors
		if obs.Errors < 1 {
			obs.Errors = 1
		}
		obs.Reason = stat.LastError
	case stat.Runs > 0:
		obs.Probed = true
		obs.Available = true
		obs.Errors = 0
	default:
		obs.Probed = stat.LastTS > 0
		obs.Available = false
	}
	return obs
}
