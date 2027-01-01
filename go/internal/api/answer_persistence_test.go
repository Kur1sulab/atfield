package api

// answer_persistence_test.go —— 健康快照持久化失败经 /api/answer 与
// /api/report.md 可达，恢复后清除；/api/ping 等既有 DTO 顶层字段保持不变。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

func TestAnswerEndpointExposesSnapshotPersistenceFailureAndRecovery(t *testing.T) {
	f := newFixture(t, nil)
	seed(t, f.store)
	dir := f.store.Config().DataDir

	blocked := filepath.Join(dir, store.FileCollectors)
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatalf("占住 collectors.json 目标路径: %v", err)
	}
	rows := []store.CollectorStatus{
		{Name: "process", Runs: 4, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "authlog", Runs: 2, Errors: 1, LastError: "需要 root 权限", LastTS: 1700000000},
	}
	f.store.SaveCollectorStatus(rows)

	code, obj := f.get(t, "/api/answer")
	if code != 200 {
		t.Fatalf("GET /api/answer=%d", code)
	}
	card, _ := obj["card"].(map[string]any)
	persist, ok := card["snapshot_persistence"].(map[string]any)
	if !ok {
		t.Fatalf("答复卡缺少 snapshot_persistence：%v", card)
	}
	msg, _ := persist["last_error"].(string)
	if msg == "" {
		t.Fatalf("持久化失败 last_error 为空：%v", persist)
	}
	if strings.Contains(msg, dir) || strings.Contains(msg, store.FileCollectors) {
		t.Fatalf("last_error 泄露路径：%q", msg)
	}

	// 既有 /api/ping DTO 契约：顶层键保持 ok/version/ts，不因诊断加字段。
	code, ping := f.get(t, "/api/ping")
	if code != 200 || len(ping) != 3 {
		t.Fatalf("/api/ping 顶层字段被改动：code=%d keys=%v", code, ping)
	}
	for _, k := range []string{"ok", "version", "ts"} {
		if _, exists := ping[k]; !exists {
			t.Fatalf("/api/ping 缺字段 %q：%v", k, ping)
		}
	}

	if err := os.RemoveAll(blocked); err != nil {
		t.Fatalf("恢复 collectors.json 路径: %v", err)
	}
	f.store.SaveCollectorStatus(rows)
	_, obj = f.get(t, "/api/answer")
	card, _ = obj["card"].(map[string]any)
	persist, ok = card["snapshot_persistence"].(map[string]any)
	if !ok {
		t.Fatalf("恢复后缺少 snapshot_persistence：%v", card)
	}
	if got, _ := persist["last_error"].(string); got != "" {
		t.Fatalf("成功写入后 last_error 未清除：%v", persist)
	}
	if got, _ := persist["last_success"].(float64); got <= 0 {
		t.Fatalf("恢复后 last_success 未更新：%v", persist)
	}
}
