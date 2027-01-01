package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

// 健康快照（collectors.json）落盘失败必须能从 store 元信息里观察，且不得
// 改写采集器自身的健康状态（CollectorStat.LastError 语义保持不变）。
// 用「同路径被目录占住」制造真实的原子写失败，而不是改权限（root 下会失效）。
func TestCollectorSnapshotPersistenceFailureIsObservableInMeta(t *testing.T) {
	dir := t.TempDir()
	st, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer st.Close()
	st.now = func() time.Time { return time.Unix(1700000100, 0) }

	if err := os.Mkdir(filepath.Join(dir, FileCollectors), 0o700); err != nil {
		t.Fatalf("占住 collectors.json 目标路径: %v", err)
	}
	st.SaveCollectorStatus([]CollectorStatus{
		{Name: "process", Runs: 5, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "authlog", Runs: 3, Errors: 1, LastError: "需要 root 权限", LastTS: 1700000000},
	})

	meta := st.Meta()
	if got := meta.Collectors["process"]; got.Runs != 5 || got.LastError != "" || got.Errors != 0 {
		t.Fatalf("写失败不得改变健康通道状态：%+v", got)
	}
	if got := meta.Collectors["authlog"]; got.LastError != "需要 root 权限" || got.Errors != 1 {
		t.Fatalf("写失败不得覆盖 collector LastError 语义：%+v", got)
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	persist, ok := obj["persistence"].(map[string]any)
	if !ok {
		t.Fatalf("Meta 缺少快照持久化诊断（persistence）：%s", raw)
	}
	if got, _ := persist["last_error"].(string); got == "" {
		t.Fatalf("写入失败后 last_error 为空：%s", raw)
	} else {
		if strings.Contains(got, dir) || strings.Contains(got, FileCollectors) || strings.Contains(got, string(os.PathSeparator)) {
			t.Fatalf("last_error 泄露了路径：%q", got)
		}
	}
	if got, _ := persist["last_attempt"].(float64); got != 1700000100 {
		t.Fatalf("last_attempt=%v，期望 1700000100：%s", persist["last_attempt"], raw)
	}
	if got, _ := persist["last_success"].(float64); got != 0 {
		t.Fatalf("写失败时 last_success 必须为 0：%s", raw)
	}
}

// 后续成功写入必须清除持久化错误并推进 last_success / last_attempt，
// 同时 collectors.json 内容仍是有效 JSON。
func TestCollectorSnapshotPersistenceRecoversAfterSuccessfulWrite(t *testing.T) {
	dir := t.TempDir()
	st, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer st.Close()
	now := int64(1700000100)
	st.now = func() time.Time { return time.Unix(now, 0) }

	blocked := filepath.Join(dir, FileCollectors)
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatalf("占住 collectors.json 目标路径: %v", err)
	}
	st.SaveCollectorStatus([]CollectorStatus{{Name: "process", Runs: 4, LastTS: 1700000000}})
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatalf("恢复目标路径: %v", err)
	}

	now = 1700000200
	st.SaveCollectorStatus([]CollectorStatus{{Name: "process", Runs: 5, LastTS: 1700000200}})

	raw, err := json.Marshal(st.Meta())
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	persist, ok := obj["persistence"].(map[string]any)
	if !ok {
		t.Fatalf("Meta 缺少 persistence：%s", raw)
	}
	if got, _ := persist["last_error"].(string); got != "" {
		t.Fatalf("成功写入后 last_error 未被清除：%s", raw)
	}
	if got, _ := persist["last_success"].(float64); got != 1700000200 {
		t.Fatalf("last_success=%v，期望 1700000200：%s", persist["last_success"], raw)
	}
	if got, _ := persist["last_attempt"].(float64); got != 1700000200 {
		t.Fatalf("last_attempt=%v，期望 1700000200：%s", persist["last_attempt"], raw)
	}
	if got := st.Meta().Collectors["process"].Runs; got != 5 {
		t.Fatalf("恢复后采集器计数=%d，期望 5", got)
	}
	fileRaw, err := os.ReadFile(blocked)
	if err != nil {
		t.Fatalf("读回 collectors.json: %v", err)
	}
	var rows map[string]CollectorStat
	if err := json.Unmarshal(fileRaw, &rows); err != nil {
		t.Fatalf("collectors.json 非 JSON: %v body=%s", err, fileRaw)
	}
	if got := rows["process"].Runs; got != 5 {
		t.Fatalf("collectors.json process.runs=%d，期望 5", got)
	}
}

// 受控 writer seam：注入带路径/凭据的写失败错误，断言诊断里只留脱敏分类，
// 不泄露任何路径或凭据；随后 writer 成功时清除错误并推进 last_success。
func TestSnapshotWriterSeamSanitizesFailureAndRecovers(t *testing.T) {
	dir := t.TempDir()
	var (
		mu      sync.Mutex
		fail    = true
		writes  int
		leakErr = fmt.Errorf(
			"store: 写 /Users/secret/.atfield-go/collectors.json.tmp-123: token=SECRET-TOKEN password=hunter2 Authorization: Bearer abc.def permission denied",
		)
	)
	st, err := New(Config{DataDir: dir, SnapshotWriter: func(path string, data []byte) error {
		mu.Lock()
		defer mu.Unlock()
		writes++
		if fail {
			return leakErr
		}
		return writeFileAtomic(path, data)
	}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer st.Close()
	now := int64(1700000300)
	st.now = func() time.Time { return time.Unix(now, 0) }

	rows := []CollectorStatus{
		{Name: "process", Runs: 5, LastTS: 1700000000, OkSince: 1699999900},
		{Name: "authlog", Runs: 3, Errors: 1, LastError: "需要 root 权限", LastTS: 1700000000},
	}
	st.SaveCollectorStatus(rows)

	meta := st.Meta()
	if writes != 1 {
		t.Fatalf("writer 调用次数=%d，期望 1", writes)
	}
	p := meta.Persistence
	if p.LastAttempt != 1700000300 || p.LastSuccess != 0 {
		t.Fatalf("持久化时间戳不对：%+v", p)
	}
	if !strings.Contains(p.LastError, "permission_denied") {
		t.Fatalf("错误分类缺失：%q", p.LastError)
	}
	for _, leaked := range []string{
		"/Users", "secret", "collectors.json", "tmp-123",
		"SECRET-TOKEN", "hunter2", "abc.def", "Bearer", "token=", "password=", "Authorization",
	} {
		if strings.Contains(p.LastError, leaked) {
			t.Fatalf("持久化诊断泄露 %q：%q", leaked, p.LastError)
		}
	}
	if got := meta.Collectors["authlog"]; got.LastError != "需要 root 权限" || got.Errors != 1 {
		t.Fatalf("写失败改写了 collector 健康：%+v", got)
	}
	if got := meta.Collectors["process"]; got.Runs != 5 || got.LastError != "" {
		t.Fatalf("写失败改写了健康通道：%+v", got)
	}

	// 恢复：writer 成功 → last_error 清空、last_success 推进、文件完整可读。
	mu.Lock()
	fail = false
	mu.Unlock()
	now = 1700000400
	st.SaveCollectorStatus(rows)
	meta = st.Meta()
	p = meta.Persistence
	if p.LastError != "" {
		t.Fatalf("成功写入后 last_error 未清除：%+v", p)
	}
	if p.LastAttempt != 1700000400 || p.LastSuccess != 1700000400 {
		t.Fatalf("恢复后时间戳不对：%+v", p)
	}
	if got := meta.Collectors["process"].Runs; got != 5 {
		t.Fatalf("恢复后 collector runs=%d，期望 5", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileCollectors))
	if err != nil {
		t.Fatalf("读回 collectors.json: %v", err)
	}
	var got map[string]CollectorStat
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("collectors.json 非 JSON: %v body=%s", err, raw)
	}
	if got["process"].Runs != 5 || got["authlog"].LastError != "需要 root 权限" {
		t.Fatalf("collectors.json 内容与 meta 不一致：%s", raw)
	}
}

// 没有真正发起落盘（MemoryOnly / ReadOnly）时不得伪造 attempt/success 时间。
func TestSnapshotPersistenceNotRecordedWithoutDiskAttempt(t *testing.T) {
	mem, err := New(Config{MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	mem.SaveCollectorStatus([]CollectorStatus{{Name: "process", Runs: 1}})
	if p := mem.Meta().Persistence; p.LastAttempt != 0 || p.LastSuccess != 0 || p.LastError != "" {
		t.Fatalf("MemoryOnly 不应记录持久化状态：%+v", p)
	}

	dir := t.TempDir()
	rw, err := New(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	rw.SaveCollectorStatus([]CollectorStatus{{Name: "process", Runs: 2}})
	_ = rw.Close()
	ro, err := New(Config{DataDir: dir, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	ro.SaveCollectorStatus([]CollectorStatus{{Name: "process", Runs: 3}})
	if p := ro.Meta().Persistence; p.LastAttempt != 0 || p.LastSuccess != 0 || p.LastError != "" {
		t.Fatalf("ReadOnly 不应记录持久化状态：%+v", p)
	}
}

// sanitizeSnapshotError 的分类与兜底：未知错误只给 write_failed，不回显原文。
func TestSanitizeSnapshotError(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{os.ErrPermission, "permission_denied"},
		{fmt.Errorf("open /x/y: %w", os.ErrPermission), "permission_denied"},
		{fmt.Errorf("write: no space left on device"), "no_space"},
		{fmt.Errorf("rename: read-only file system"), "read_only_fs"},
		{fmt.Errorf("open: no such file or directory"), "path_missing"},
		{fmt.Errorf("boom /private/tmp/secret token=abc"), "write_failed"},
	}
	for _, tc := range cases {
		got := sanitizeSnapshotError(tc.err)
		if !strings.Contains(got, tc.want) {
			t.Fatalf("sanitize(%v)=%q，期望包含 %q", tc.err, got, tc.want)
		}
		for _, leaked := range []string{"/x/y", "/private/tmp", "token=abc"} {
			if strings.Contains(got, leaked) {
				t.Fatalf("sanitize(%v) 泄露 %q：%q", tc.err, leaked, got)
			}
		}
	}
	if got := sanitizeSnapshotError(nil); got != "" {
		t.Fatalf("nil error 应返回空串，实际 %q", got)
	}
}
