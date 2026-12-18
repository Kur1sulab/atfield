package service

// round_answer_test.go —— 真实 Service.Round 端到端回归。
//
// 生产语义：Probe 失败（权限/超时/缺二进制）的采集器必须把**真实原因**写进
// collectors.json，而不是一行泛化的「当前不可用」或空 last_error；随后只读
// 回放（CLI --answer）与 /api/answer 都必须从这份持久化状态读出同一组
// BlindspotInquiry。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/answercard"
	"github.com/Kur1sulab/atfield/go/internal/collector"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

type roundInquiry struct {
	Wall          string `json:"wall"`
	Collector     string `json:"collector"`
	Reason        string `json:"reason"`
	EvidenceState string `json:"evidence_state"`
}

func answerInquiries(t *testing.T, svc *Service) []roundInquiry {
	t.Helper()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/answer")
	if err != nil {
		t.Fatalf("GET /api/answer: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/answer=%d body=%s", resp.StatusCode, body)
	}
	var envelope struct {
		Card struct {
			Inquiries []roundInquiry `json:"blindspot_inquiries"`
		} `json:"card"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("/api/answer 非 JSON: %v body=%s", err, body)
	}
	if len(envelope.Card.Inquiries) == 0 {
		t.Fatalf("/api/answer 缺少 blindspot_inquiries: %s", body)
	}
	return envelope.Card.Inquiries
}

func cardInquiries(t *testing.T, card answercard.Card) []roundInquiry {
	t.Helper()
	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Inquiries []roundInquiry `json:"blindspot_inquiries"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded.Inquiries
}

func hasInquiry(list []roundInquiry, wall, collectorName, reason, state string) bool {
	for _, inq := range list {
		if inq.Wall == wall && inq.Collector == collectorName && inq.Reason == reason && inq.EvidenceState == state {
			return true
		}
	}
	return false
}

type barrierBlindspot struct {
	Type string `json:"type"`
	Wall string `json:"wall"`
}

// barrierBlindspots 读 /api/barrier 的盲区列表：它和 /api/answer 必须对
// 同一个失败通道给出同一种定性（permission_insufficient vs collection_uncovered）。
func barrierBlindspots(t *testing.T, svc *Service) []barrierBlindspot {
	t.Helper()
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/barrier")
	if err != nil {
		t.Fatalf("GET /api/barrier: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/barrier=%d body=%s", resp.StatusCode, body)
	}
	var envelope struct {
		Blindspots []barrierBlindspot `json:"blindspots"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("/api/barrier 非 JSON: %v body=%s", err, body)
	}
	return envelope.Blindspots
}

func hasBlindspot(list []barrierBlindspot, typ, wall string) bool {
	for _, b := range list {
		if b.Type == typ && b.Wall == wall {
			return true
		}
	}
	return false
}

func TestRoundPersistsProbeFailureReasonsIntoAnswerCard(t *testing.T) {
	permissionReason := "需要 root 与 Full Disk Access：EndpointSecurity 只允许 root 建 ES client"
	timeoutReason := "自检超时（8s）"
	missingReason := "系统无 /usr/bin/eslogger（EndpointSecurity 订阅需要 macOS 11+）"

	cols := []collector.Collector{
		&fakeCollector{name: "process", mode: collector.ModePoll, interval: time.Hour},
		&fakeCollector{name: "integrity", mode: collector.ModePoll, interval: time.Hour},
		&fakeCollector{name: "persistence", mode: collector.ModePoll, interval: time.Hour},
		&fakeCollector{name: "network", mode: collector.ModePoll, interval: time.Hour},
		&fakeCollector{name: "session", mode: collector.ModePoll, interval: time.Hour},
		&fakeCollector{name: "authlog", mode: collector.ModePoll, interval: time.Hour, probeErr: errors.New(permissionReason)},
		&fakeCollector{name: "logstream", mode: collector.ModePoll, interval: time.Hour, probeErr: errors.New(timeoutReason)},
		&fakeCollector{name: "privileged", mode: collector.ModePoll, interval: time.Hour, probeErr: errors.New(missingReason)},
	}

	dir := t.TempDir()
	svc := newServiceWith(t, cols, func(o *Options) { o.DataDir = dir })
	svc.Round(context.Background())

	// 1) collectors.json 必须带上每个不可用采集器的真实 probe 失败原因。
	raw, err := os.ReadFile(filepath.Join(dir, store.FileCollectors))
	if err != nil {
		t.Fatalf("读取 collectors.json: %v", err)
	}
	var persisted map[string]store.CollectorStat
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("collectors.json 非 JSON: %v body=%s", err, raw)
	}
	wantReasons := map[string]string{
		"authlog":    permissionReason,
		"logstream":  timeoutReason,
		"privileged": missingReason,
	}
	for name, want := range wantReasons {
		stat, ok := persisted[name]
		if !ok {
			t.Fatalf("collectors.json 缺少不可用采集器 %s：%s", name, raw)
		}
		if stat.LastError != want {
			t.Fatalf("collectors.json[%s].last_error=%q，期望真实 probe 原因 %q", name, stat.LastError, want)
		}
		if strings.Contains(stat.LastError, "当前不可用") {
			t.Fatalf("collectors.json[%s] 被泛化文案覆盖：%q", name, stat.LastError)
		}
	}

	// 2) 同一进程内的 /api/answer 必须读出三类真实原因。
	apiInquiries := answerInquiries(t, svc)
	for _, want := range []struct{ wall, collector, reason, state string }{
		{"credentials", "authlog", "permission_denied", "blocked"},
		{"signal", "logstream", "timeout", "timed_out"},
		{"signal", "privileged", "collection_missing", "missing"},
	} {
		if !hasInquiry(apiInquiries, want.wall, want.collector, want.reason, want.state) {
			t.Fatalf("/api/answer 缺少 %+v 问询：%+v", want, apiInquiries)
		}
	}

	// 3) 关闭后用只读 store 回放（CLI --answer 的同一条路径），结论必须一致。
	if err := svc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	ro, err := store.New(store.Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("只读打开: %v", err)
	}
	defer ro.Close()
	replay := answercard.FromStore(ro, time.Unix(1700000000, 0), "round-host", "darwin")
	replayInquiries := cardInquiries(t, replay)
	for _, want := range []struct{ wall, collector, reason, state string }{
		{"credentials", "authlog", "permission_denied", "blocked"},
		{"signal", "logstream", "timeout", "timed_out"},
		{"signal", "privileged", "collection_missing", "missing"},
	} {
		if !hasInquiry(replayInquiries, want.wall, want.collector, want.reason, want.state) {
			t.Fatalf("只读回放缺少 %+v 问询：%+v", want, replayInquiries)
		}
	}
	md := replay.Markdown()
	for _, want := range []string{"原因 `permission_denied`", "原因 `timeout`", "原因 `collection_missing`"} {
		if !strings.Contains(md, want) {
			t.Fatalf("只读回放 Markdown 缺少 %q:\n%s", want, md)
		}
	}
}

// TestRunLoopKeepsProbeFailureAcrossConcurrentFlushes：真实 Run 并发采集
// 循环里，Probe 失败的通道在别的采集器持续 flush 之后仍然保留真实原因，
// collectors.json 与 /api/answer 两端一致。
//
// 复现过的 overlay 现象：authlog Probe 报「需要 root 权限」后，
// collectors.json 里 authlog 变成 Runs=0/Errors=0/LastError=""，
// /api/answer 掉成 collection_missing，而 /api/barrier 仍是
// permission_insufficient——三端不一致。
func TestRunLoopKeepsProbeFailureAcrossConcurrentFlushes(t *testing.T) {
	const reason = "需要 root 权限（读 /var/log/auth.log）"
	cols := []collector.Collector{
		&fakeCollector{name: "authlog", mode: collector.ModePoll, interval: time.Second, probeErr: errors.New(reason)},
		&fakeCollector{name: "process", mode: collector.ModePoll, interval: time.Second},
		&fakeCollector{name: "network", mode: collector.ModePoll, interval: time.Second},
		&fakeCollector{name: "session", mode: collector.ModePoll, interval: time.Second},
		&fakeCollector{name: "persistence", mode: collector.ModePoll, interval: time.Second},
	}

	dir := t.TempDir()
	svc, err := New(Options{Addr: "127.0.0.1:0", DataDir: dir, Collectors: cols})
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Run 未在 5s 内退出")
		}
	}()

	path := filepath.Join(dir, store.FileCollectors)
	readStatus := func() (map[string]store.CollectorStat, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var got map[string]store.CollectorStat
		if err := json.Unmarshal(raw, &got); err != nil {
			return nil, fmt.Errorf("collectors.json 非 JSON（len=%d）: %v", len(raw), err)
		}
		return got, nil
	}

	// 1) 等到 authlog 的 probe 失败原因第一次落盘。
	deadline := time.Now().Add(5 * time.Second)
	var status map[string]store.CollectorStat
	for {
		got, err := readStatus()
		if err == nil {
			status = got
			if status["authlog"].LastError == reason {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("collectors.json 5s 内没有写入 authlog probe 失败原因：err=%v status=%+v", err, status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := status["authlog"]; st.Runs != 0 || st.Errors < 1 || st.LastError != reason {
		t.Fatalf("authlog 健康状态 = %+v，期望 Runs=0 Errors>=1 LastError=%q", st, reason)
	}

	// 2) 同一时刻 /api/answer 必须把 authlog 判成权限阻塞，而不是 collection_missing。
	if inq := answerInquiries(t, svc); !hasInquiry(inq, "credentials", "authlog", "permission_denied", "blocked") {
		t.Fatalf("/api/answer 缺少 credentials/authlog/permission_denied：%+v", inq)
	}
	// /api/barrier 必须给出同一种定性（permission_insufficient），三端一致。
	if bs := barrierBlindspots(t, svc); !hasBlindspot(bs, "permission_insufficient", "credentials") {
		t.Fatalf("/api/barrier 缺少 credentials/permission_insufficient：%+v", bs)
	}

	// 3) 健康采集器继续 flush 一个完整周期后，原因仍不能被旧快照覆盖。
	time.Sleep(1300 * time.Millisecond)
	status, err = readStatus()
	if err != nil {
		t.Fatalf("第二轮读 collectors.json: %v", err)
	}
	if st := status["authlog"]; st.LastError != reason || st.Errors < 1 {
		t.Fatalf("并发 flush 后 authlog 健康状态 = %+v，probe 失败原因被覆盖（期望 %q）", st, reason)
	}
	if inq := answerInquiries(t, svc); !hasInquiry(inq, "credentials", "authlog", "permission_denied", "blocked") {
		t.Fatalf("并发 flush 后 /api/answer 丢失 permission_denied：%+v", inq)
	}
	if bs := barrierBlindspots(t, svc); !hasBlindspot(bs, "permission_insufficient", "credentials") {
		t.Fatalf("并发 flush 后 /api/barrier 丢失 permission_insufficient：%+v", bs)
	}
}
