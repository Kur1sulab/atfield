package answercard

// fromstore_persistence_test.go —— 健康快照持久化失败要在答复卡诊断里可见，
// 但不能把采集通道可用性一起拖下水（可用性只由采集器健康决定）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

func TestFromStoreSurfacesSnapshotPersistenceFailureWithoutChangingCollectorAvailability(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	// 让 collectors.json 的原子 rename 目标失效（同路径被目录占住）。
	blocked := filepath.Join(dir, store.FileCollectors)
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatalf("占住 collectors.json 目标路径: %v", err)
	}
	rows := healthyCollectorStatuses()
	st.SaveCollectorStatus(rows)

	card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")

	// 采集器健康全是 Runs>0 且无错误：持久化失败不得把任何通道判成不可用。
	inquiries := decodeInquiries(t, card)
	if len(inquiries) != len(card.Walls) {
		t.Fatalf("健康通道零信号应有 %d 条问询，实际 %d：%+v", len(card.Walls), len(inquiries), inquiries)
	}
	for _, inq := range inquiries {
		if inq.Reason != "unchanged" || inq.EvidenceState != "zero_signal" {
			t.Fatalf("持久化失败不得改变采集通道可用性：%+v", inq)
		}
	}

	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	persist, ok := obj["snapshot_persistence"].(map[string]any)
	if !ok {
		t.Fatalf("答复卡缺少 snapshot_persistence 诊断：%s", raw)
	}
	msg, _ := persist["last_error"].(string)
	if msg == "" {
		t.Fatalf("持久化失败未暴露 last_error：%s", raw)
	}
	if strings.Contains(msg, dir) || strings.Contains(msg, store.FileCollectors) {
		t.Fatalf("答复卡持久化诊断泄露路径：%q", msg)
	}
	if got, _ := persist["last_attempt"].(float64); got <= 0 {
		t.Fatalf("last_attempt 缺失：%s", raw)
	}

	md := card.Markdown()
	if !strings.Contains(md, "健康快照持久化") || !strings.Contains(md, "写入失败") {
		t.Fatalf("Markdown 未暴露持久化失败诊断：\n%s", md)
	}
	if strings.Contains(md, dir) {
		t.Fatalf("Markdown 诊断泄露数据目录路径：\n%s", md)
	}

	// 恢复：目标路径可用后再 flush 一次，错误必须消失。
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatalf("恢复 collectors.json 路径: %v", err)
	}
	st.SaveCollectorStatus(rows)
	recovered := FromStore(st, time.Unix(1700000100, 0), "store-host", "darwin")
	raw, err = json.Marshal(recovered)
	if err != nil {
		t.Fatal(err)
	}
	obj = nil
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	persist, ok = obj["snapshot_persistence"].(map[string]any)
	if !ok {
		t.Fatalf("恢复后缺少 snapshot_persistence 诊断：%s", raw)
	}
	if got, _ := persist["last_error"].(string); got != "" {
		t.Fatalf("成功写入后 last_error 未清除：%s", raw)
	}
	if got, _ := persist["last_success"].(float64); got <= 0 {
		t.Fatalf("恢复后 last_success 未更新：%s", raw)
	}
	if strings.Contains(recovered.Markdown(), "写入失败") {
		t.Fatalf("恢复后 Markdown 仍显示写入失败：\n%s", recovered.Markdown())
	}
}

// 通过受控 writer seam 注入「带路径 + 凭据形状」的错误文本：答复卡 JSON 与
// Markdown 只能带出脱敏分类，绝不能回显路径或凭据值。
func TestFromStoreSnapshotPersistenceErrorIsSanitized(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Config{
		DataDir: dir,
		SnapshotWriter: func(path string, data []byte) error {
			return fmt.Errorf(
				"write /Users/vqzmcfao/.atfield-go/collectors.json.tmp-7: token=TOK9876 cookie=atfield_session=SESS123 Authorization: Bearer BEARER555 permission denied",
			)
		},
	})
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()
	st.SaveCollectorStatus(healthyCollectorStatuses())

	card := FromStore(st, time.Unix(1700000000, 0), "store-host", "darwin")
	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	md := card.Markdown()
	for _, body := range []string{string(raw), md} {
		for _, leaked := range []string{
			"/Users", "vqzmcfao", "collectors.json", "tmp-7",
			"TOK9876", "atfield_session=SESS123", "token=", "cookie=", "Authorization", "Bearer",
		} {
			if strings.Contains(body, leaked) {
				t.Fatalf("答复卡泄露 %q：\n%s", leaked, body)
			}
		}
	}
	if !strings.Contains(md, "permission_denied") {
		t.Fatalf("Markdown 未给出脱敏分类：\n%s", md)
	}
}
