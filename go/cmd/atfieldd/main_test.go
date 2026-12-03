package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

func TestHistoricalAnswerCardUsesPersistedEventsAndProvenance(t *testing.T) {
	dir := t.TempDir()
	eventsPath := filepath.Join(dir, store.FileEvents)
	events := []model.Event{
		{Kind: "process.suspicious", Source: "process", TS: 1700000000, Severity: "medium", EID: "persisted-process"},
		{Kind: "net.connect", Source: "network", TS: 1700000001, Severity: "info", EID: "persisted-network"},
	}
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		row, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(row, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := store.New(store.Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	card := buildHistoricalAnswerCard(st, time.Unix(1700000060, 0), "test-host", "darwin")
	if card.EvidenceSummary.Total != 2 || len(card.Evidence) != 2 {
		t.Fatalf("历史事件没有完整进入答题卡: summary=%+v evidence=%+v", card.EvidenceSummary, card.Evidence)
	}
	md := card.Markdown()
	for _, want := range []string{
		"persisted-process",
		"persisted-network",
		"事件 id `persisted-process`",
		"文件 `" + eventsPath + "` 第 1 行",
		"<section data-blindspot>",
		"## 未知",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("历史答题卡缺少真实来源 %q:\n%s", want, md)
		}
	}
	if card.Conclusion == "能说守住" {
		t.Fatalf("存在覆盖盲区时不得声称守住: %+v", card)
	}
}
