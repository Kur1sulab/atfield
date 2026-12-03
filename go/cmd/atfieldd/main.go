// Command atfieldd 是心之壁 Go 版的服务入口。
//
// 两种形态：
//
//	atfieldd --serve --addr 127.0.0.1:8866   常驻服务（采集 + 检测 + HTTP 控制台）
//	atfieldd --once [--all]                  一次性采集，把事件打到 stdout（对拍/排障）
//
// 常驻形态的全部装配在 internal/service：main 只负责解析参数、装信号、
// 把退出码翻译给人看。服务内部永远不自动封禁——封禁要么由人从控制台点，
// 要么根本不存在（默认 dry-run，见 service.Options.LiveEnforce）。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/answercard"
	"github.com/Kur1sulab/atfield/go/internal/collector"
	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/service"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

// Version 由构建时 ldflags 注入：
//
//	go build -ldflags "-X main.Version=v1.0.0-go"
var Version = "0.2.0-go"

func main() {
	var (
		once     = flag.Bool("once", false, "跑一轮采集并把事件以 JSON 输出")
		selftest = flag.Bool("selftest", false, "只跑采集器可用性自检")
		asJSON   = flag.Bool("json", true, "JSON 输出（--selftest 时同样适用）")
		allEv    = flag.Bool("all", false, "--once 时输出全部事件而非只给样本（对拍/统计用）")
		now      = flag.Bool("now", false, "生成一页 Markdown 应急答题卡（现场采集，不输出原始事件）")
		answer   = flag.Bool("answer", false, "读取 ~/.atfield-go 中的真实事件并输出一页 Markdown 答题卡")
		cardOut  = flag.String("answer-card", "", "答题卡输出路径；空值写入 stdout")
		showVer  = flag.Bool("version", false, "打印版本")

		// 常驻服务
		serve       = flag.Bool("serve", false, "常驻服务：采集 + 规则检测 + HTTP 控制台")
		addr        = flag.String("addr", service.DefaultAddr, "监听地址（仅回环；对外开放需 --allow-remote + --token）")
		dataDir     = flag.String("data-dir", "", "数据目录（默认 ~/.atfield-go；与 Python 版 ~/.atfield 隔离，两边落盘 schema 不同）")
		token       = flag.String("token", os.Getenv("ATFIELD_TOKEN"), "访问令牌；设置后 /api/* 需 Bearer 或 atfield_session Cookie")
		allowRemote = flag.Bool("allow-remote", false, "显式允许监听非回环地址（必须同时给 --token）")
		enforceLive = flag.Bool("enforce-live", false, "允许人从控制台下发**真实**防火墙规则（默认 dry-run）")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("atfieldd %s (%s)\n", Version, collector.Platform)
		return
	}

	if *serve && (*once || *selftest) {
		fmt.Fprintln(os.Stderr, "--serve 与 --once/--selftest 互斥：常驻服务请单独用 --serve")
		os.Exit(2)
	}
	if *now && (*serve || *once || *selftest || *answer) {
		fmt.Fprintln(os.Stderr, "--now 与 --serve/--once/--selftest/--answer 互斥")
		os.Exit(2)
	}
	if *answer && (*serve || *once || *selftest) {
		fmt.Fprintln(os.Stderr, "--answer 与 --serve/--once/--selftest 互斥")
		os.Exit(2)
	}
	if *serve {
		os.Exit(runServe(serveOptions{
			Addr: *addr, DataDir: *dataDir, Token: *token,
			AllowRemote: *allowRemote, LiveEnforce: *enforceLive,
		}))
	}
	if *answer {
		if err := writeHistoricalAnswerCard(*dataDir, *cardOut); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	builders := collector.Registry()
	collectors := make([]collector.Collector, 0, len(builders))
	for _, build := range builders {
		collectors = append(collectors, build(collector.Config{}))
	}

	if *now {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := writeAnswerCard(ctx, collectors, *cardOut); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *selftest {
		type row struct {
			Name      string `json:"name"`
			Mode      string `json:"mode"`
			Interval  string `json:"interval"`
			Available bool   `json:"available"`
			Reason    string `json:"reason,omitempty"`
		}
		rows := make([]row, 0, len(collectors))
		for _, c := range collectors {
			var reason string
			avail := c.Probe() == nil
			if !avail {
				reason = c.Probe().Error()
			}
			rows = append(rows, row{c.Name(), c.Mode(), c.Interval().String(), avail, reason})
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"platform": collector.Platform, "collectors": rows})
			return
		}
		for _, r := range rows {
			state := "可用"
			if !r.Available {
				state = "不可用：" + r.Reason
			}
			fmt.Printf("%-14s %-7s %-8s %s\n", r.Name, r.Mode, r.Interval, state)
		}
		return
	}

	if *once {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var all []map[string]any
		for _, c := range collectors {
			t0 := time.Now()
			evs, err := c.Collect(ctx)
			ms := time.Since(t0).Milliseconds()
			entry := map[string]any{
				"collector": c.Name(), "ms": ms, "events": len(evs),
			}
			// 清点条数：persistence 这类「全量清点、少数命中」的采集器，
			// 只报事件数会让人以为只看了几条。
			if ic, ok := c.(interface{ Items() int }); ok {
				entry["items"] = ic.Items()
			}
			if err != nil {
				entry["error"] = err.Error()
			}
			if len(evs) > 0 {
				if *allEv {
					entry["events_list"] = evs
				} else {
					entry["sample"] = evs[:min(3, len(evs))]
				}
			}
			all = append(all, entry)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"platform": collector.Platform, "version": Version, "runs": all})
		return
	}

	flag.Usage()
}

// serveOptions 常驻形态的命令行参数（单独一个结构体是为了让 runServe
// 不用读全局 flag：测试/将来子命令化时能直接构造）。
type serveOptions struct {
	Addr        string
	DataDir     string
	Token       string
	AllowRemote bool
	LiveEnforce bool
}

// runServe 起常驻服务，返回进程退出码。
//
// 信号处理放在这里而不是 service 里：service 只认 context，不知道
// SIGINT/SIGTERM 是什么——这样它才能在测试里被 cancel 掉而不牵扯信号。
func runServe(o serveOptions) int {
	logger := log.New(os.Stderr, "atfieldd ", log.LstdFlags|log.Lmsgprefix)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	svc, err := service.New(service.Options{
		Addr: o.Addr, DataDir: o.DataDir, Version: Version,
		Token: o.Token, AllowRemote: o.AllowRemote, LiveEnforce: o.LiveEnforce,
		Logger: logger,
	})
	if err != nil {
		// 启动失败就是失败：不降级成「只跑采集不提供控制台」，
		// 那种半残状态在生产上比直接退出更难排查。
		logger.Printf("启动失败: %v", err)
		return 1
	}
	if err := svc.Run(ctx); err != nil {
		logger.Printf("运行失败: %v", err)
		return 1
	}
	return 0
}

func writeAnswerCard(ctx context.Context, collectors []collector.Collector, output string) error {
	observations := make([]answercard.CollectorObservation, 0, len(collectors))
	events := make([]model.Event, 0)

	for _, c := range collectors {
		observation := answercard.CollectorObservation{
			Name: c.Name(), Mode: c.Mode(), Interval: c.Interval().String(),
			Probed: true, Available: true,
		}
		if starter, ok := c.(interface{ Start(context.Context) }); ok {
			starter.Start(ctx)
		}
		probeErr := c.Probe()
		if probeErr != nil {
			observation.Available = false
			observation.Reason = probeErr.Error()
			observations = append(observations, observation)
			continue
		}
		collected, err := c.Collect(ctx)
		observation.Runs = 1
		if err != nil {
			observation.Errors = 1
			observation.Reason = err.Error()
		} else {
			for i := range collected {
				collected[i].Normalize()
			}
			events = append(events, collected...)
		}
		observations = append(observations, observation)
	}
	for _, c := range collectors {
		_ = c.Close()
	}

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "本机"
	}
	card := answercard.Build(answercard.Input{
		Host:        host,
		Platform:    collector.Platform,
		GeneratedAt: time.Now(),
		Collectors:  observations,
		Events:      events,
	})
	if output == "" {
		return card.WriteMarkdown(os.Stdout)
	}
	dir := filepath.Dir(output)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建答题卡目录: %w", err)
		}
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("打开答题卡输出: %w", err)
	}
	if err := card.WriteMarkdown(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("写入答题卡: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("关闭答题卡输出: %w", err)
	}
	return nil
}

func writeHistoricalAnswerCard(dataDir, output string) error {
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("解析 Go 数据目录: %w", err)
		}
		dataDir = filepath.Join(home, ".atfield-go")
	}
	st, err := store.New(store.Config{DataDir: dataDir, ReadOnly: true})
	if err != nil {
		return fmt.Errorf("打开历史证据目录: %w", err)
	}
	defer st.Close()

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "本机"
	}
	card := buildHistoricalAnswerCard(st, time.Now(), host, collector.Platform)
	return writeCardMarkdown(card, output)
}

func buildHistoricalAnswerCard(st *store.Store, generatedAt time.Time, host, platform string) answercard.Card {
	events := st.SnapshotEvents(store.DefaultMaxEvents, "", "", "")
	findings := st.SnapshotFindings(store.DefaultMaxFindings, "")

	// 历史回放没有一次真实 Probe 运行，所以只把数据里实际出现过的
	// source 投影成观测通道；缺失的 required collector 会明确成为盲区，
	// 不用“全部可用”的占位状态掩盖覆盖不足。
	counts := make(map[string]int)
	for _, event := range events {
		name := event.Source
		if name == "" {
			continue
		}
		counts[name]++
	}
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	observations := make([]answercard.CollectorObservation, 0, len(names))
	for _, name := range names {
		observations = append(observations, answercard.CollectorObservation{
			Name: name, Probed: true, Available: true, Runs: 1,
		})
	}
	return answercard.Build(answercard.Input{
		Host:        host,
		Platform:    platform,
		GeneratedAt: generatedAt,
		Collectors:  observations,
		Events:      events,
		Findings:    findings,
	})
}

func writeCardMarkdown(card answercard.Card, output string) error {
	if output == "" {
		return card.WriteMarkdown(os.Stdout)
	}
	dir := filepath.Dir(output)
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建答题卡目录: %w", err)
		}
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("打开答题卡输出: %w", err)
	}
	if err := card.WriteMarkdown(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("写入答题卡: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("关闭答题卡输出: %w", err)
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
