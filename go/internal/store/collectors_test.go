package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

// 采集器健康状态要能在只读回放（CLI --answer）里读回，否则答复卡只能
// 固定 Probed=true/Available=true 或把全部通道当成未登记。
func TestCollectorStatusPersistsForReadOnlyReplay(t *testing.T) {
	dir := t.TempDir()
	s1, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New#1: %v", err)
	}
	if err := s1.AddEvents([]model.Event{{Kind: "process.observe", Source: "process", TS: 1700000000, EID: "e1"}}); err != nil {
		t.Fatalf("AddEvents: %v", err)
	}
	s1.SaveCollectorStatus([]CollectorStatus{
		{Name: "authlog", Runs: 3, Errors: 1, LastError: "需要 root 权限", LastTS: 1700000000},
		{Name: "process", Runs: 5, OkSince: 1699999900, LastTS: 1700000000},
	})
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	ro, err := New(Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("只读打开: %v", err)
	}
	defer ro.Close()
	meta := ro.Meta()
	if got := meta.Collectors["authlog"].LastError; got != "需要 root 权限" {
		t.Fatalf("只读回放丢失 authlog 健康状态：%+v", meta.Collectors)
	}
	if got := meta.Collectors["authlog"].Errors; got != 1 {
		t.Fatalf("只读回放 authlog errors=%d，期望 1", got)
	}
	if got := meta.Collectors["process"].Runs; got != 5 {
		t.Fatalf("只读回放 process runs=%d，期望 5", got)
	}

	// 损坏的 collectors.json 只忽略，不能挡住只读打开。
	if err := os.WriteFile(filepath.Join(dir, "collectors.json"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	ro2, err := New(Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatalf("collectors.json 损坏时只读打开失败: %v", err)
	}
	defer ro2.Close()
	if got := len(ro2.Meta().Collectors); got != 0 {
		t.Fatalf("损坏的 collectors.json 应被忽略，实际仍有 %d 条", got)
	}
}

// TestSaveCollectorStatusConcurrentWritersAndReaders 回归：多个采集器
// goroutine 并发 flush 健康状态时，collectors.json 必须始终是完整 JSON，
// 不能出现空文件/半截 JSON，也不能因为并发写丢掉别的通道行。
//
// 旧实现用固定的 collectors.json.tmp：两个写者同时 O_TRUNC 同一个临时
// 文件，互相截断，rename 出来的就是空文件或半个 JSON；读侧（只读答复卡、
// 面板）随即 parse 失败。
func TestSaveCollectorStatusConcurrentWritersAndReaders(t *testing.T) {
	dir := t.TempDir()
	st, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer st.Close()

	names := []string{"process", "network", "authlog", "privileged", "logstream", "session"}
	initial := make([]CollectorStatus, 0, len(names))
	for _, n := range names {
		initial = append(initial, CollectorStatus{Name: n, Runs: 1, LastTS: 1})
	}
	st.SaveCollectorStatus(initial)

	path := filepath.Join(dir, FileCollectors)
	const (
		writers = 6
		rounds  = 40
	)
	stop := make(chan struct{})
	errCh := make(chan error, writers+4)

	var readers sync.WaitGroup
	for r := 0; r < 4; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					errCh <- fmt.Errorf("读 collectors.json: %w", err)
					return
				}
				var got map[string]CollectorStat
				if err := json.Unmarshal(raw, &got); err != nil {
					errCh <- fmt.Errorf("collectors.json 非 JSON（len=%d）: %v", len(raw), err)
					return
				}
				if len(got) < len(names) {
					errCh <- fmt.Errorf("collectors.json 缺行：%d < %d", len(got), len(names))
					return
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			owner := names[idx%len(names)]
			for i := 0; i < rounds; i++ {
				// 每次传全量行，模拟服务层 flushStatus（每个采集器一行不落）。
				rows := make([]CollectorStatus, 0, len(names))
				for _, n := range names {
					row := CollectorStatus{Name: n, Runs: int64(1 + i), LastTS: float64(1000 + i)}
					if n == owner {
						row.Errors = 1
						row.LastError = fmt.Sprintf("probe %s 失败 #%d", n, i)
					}
					rows = append(rows, row)
				}
				st.SaveCollectorStatus(rows)
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	readers.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// 并发结束后再写一次：最后一份快照必须原样落盘（probe 失败原因不丢）。
	st.SaveCollectorStatus([]CollectorStatus{
		{Name: "authlog", Runs: 0, Errors: 1, LastError: "需要 root 权限"},
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读最终 collectors.json: %v", err)
	}
	var final map[string]CollectorStat
	if err := json.Unmarshal(raw, &final); err != nil {
		t.Fatalf("最终 collectors.json 非 JSON: %v body=%s", err, raw)
	}
	for _, n := range names {
		if _, ok := final[n]; !ok {
			t.Fatalf("最终 collectors.json 缺少通道 %s：%s", n, raw)
		}
	}
	if got := final["authlog"].LastError; got != "需要 root 权限" {
		t.Fatalf("最终 collectors.json authlog.last_error=%q，期望 probe 失败原因", got)
	}
}
