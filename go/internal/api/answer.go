package api

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/answercard"
	"github.com/Kur1sulab/atfield/go/internal/collector"
)

// 这一层把「一张可带走的答复卡」暴露成 Web 入口真正能用的东西。
//
// 背景：DESIGN-MASTER-v2.md 曾把心之壁写成「不以 Web 控制台为入口」，
// 2026-12-03 哥哥拍板改成 **以 Web 为入口**。既然 Web 是入口，答复卡就不能
// 只活在 CLI 里——否则浏览器里那个「导出报告 / 自检」按钮永远是 disabled 的
// 摆设，而摆设控件是明令禁止的。

// answerCard 用存储里的真实记录构建答复卡。
//
// 与 CLI --answer 走同一个 answercard.FromStore，终端与浏览器读到同一张卡；
// 时钟走 s.cfg.Now()，测试可固定时间。
func (s *Server) answerCard() answercard.Card {
	return answercard.FromStore(s.cfg.Store, s.cfg.Now(), s.cfg.Host, collector.Platform)
}

// handleAnswerCard 返回答题卡 JSON（只读，read 能力即可）。
//
// 外层键 {"ok":true,"card":{...}}：前端渲染三层文案（机器结论 / 人工裁定 /
// 不可达）直接用 card 对象，不用再拼一遍 overview/views/barrier。
func (s *Server) handleAnswerCard(w http.ResponseWriter, r *http.Request) {
	if s.guard(w, r, "read") == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"card": s.answerCard(),
	})
}

// handleReportMarkdown 与 Python 版 /api/report.md 同契约：
// text/markdown + attachment 文件名 atfield-report-<时间戳>.md，admin 能力。
//
// 内容就是答复卡的 Markdown 形态，不再是「另一个需要维护的报告模板」。
func (s *Server) handleReportMarkdown(w http.ResponseWriter, r *http.Request) {
	if s.guard(w, r, "admin") == nil {
		return
	}
	card := s.answerCard()
	name := fmt.Sprintf("atfield-report-%s.md", card.GeneratedAt.Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := w.Write([]byte(card.Markdown())); err != nil {
		// 客户端断开是常态，不需要写回错误信封（头已经发出去了）。
		return
	}
}

// SelfTestRow 一行采集通道自检结果。字段与 CLI --selftest 的 JSON 同名同义。
type SelfTestRow struct {
	Name      string `json:"name"`
	Mode      string `json:"mode"`
	Interval  string `json:"interval"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// selftestProbeTimeout 单个采集器 Probe 的上限。
//
// Probe 会跑外部命令（vmmap / lsof / log show 之类），个别环境下可能卡住。
// 这里给每个通道一个硬上限，超时按「不可用：自检超时」记，不许让一个卡住的
// 通道把整张自检表拖成 504。
const selftestProbeTimeout = 8 * time.Second

// handleSelfTest 跑一次采集通道可用性自检（只读 Probe，不落库、不改状态）。
//
// 与 Python 版 POST /api/selftest 同语义（admin）；用 GET 也接受，因为这是
// 纯读操作——拒绝 GET 只会让浏览器地址栏调试变麻烦，不会更安全。
//
// 探测实现可由 Config.SelfTest 注入：契约对拍要能在不 fork 本机命令
// （ps/lsof/log show）的前提下驱动这个端点，否则对拍就得依赖 root 与
// 真实进程表，换台机器数字就变。
func (s *Server) handleSelfTest(w http.ResponseWriter, r *http.Request) {
	if s.guard(w, r, "admin") == nil {
		return
	}
	var rows []SelfTestRow
	if s.cfg.SelfTest != nil {
		rows = s.cfg.SelfTest()
	} else {
		rows = runSelfTest()
	}
	available := 0
	for _, row := range rows {
		if row.Available {
			available++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"platform":   collector.Platform,
		"checked_at": s.ts(),
		"total":      len(rows),
		"available":  available,
		"collectors": rows,
	})
}

// runSelfTest 并发探测全部采集器，每个通道独立超时。
//
// 并发度限 4：这些 Probe 大多要 fork 外部命令，全量并发会把本机压出抖动，
// 反而制造假「不可用」。
func runSelfTest() []SelfTestRow {
	builders := collector.Registry()
	rows := make([]SelfTestRow, len(builders))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, build := range builders {
		i, build := i, build
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			c := build(collector.Config{})
			defer func() { _ = c.Close() }()

			row := SelfTestRow{Name: c.Name(), Mode: c.Mode(), Interval: c.Interval().String()}
			done := make(chan error, 1)
			go func() { done <- c.Probe() }()
			select {
			case err := <-done:
				row.Available = err == nil
				if err != nil {
					row.Reason = err.Error()
				}
			case <-time.After(selftestProbeTimeout):
				row.Available = false
				row.Reason = "自检超时（" + selftestProbeTimeout.String() + "）"
			}
			rows[i] = row
		}()
	}
	wg.Wait()
	return rows
}
