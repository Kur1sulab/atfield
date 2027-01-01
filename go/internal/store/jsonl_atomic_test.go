package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomicRemovesTempAfterRenameFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, FileCollectors)
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("占住目标路径：%v", err)
	}

	if err := writeFileAtomic(target, []byte(`{"process":{"runs":1}}`)); err == nil {
		t.Fatal("目标是目录时 writeFileAtomic 应返回错误")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取临时目录：%v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), FileCollectors+".tmp-") {
			t.Fatalf("rename 失败后遗留临时文件：%s", entry.Name())
		}
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		t.Fatalf("失败路径不应改变目标目录：info=%v err=%v", info, err)
	}
}
