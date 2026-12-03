package api

// barrier_test.go —— 答题卡端点契约测试。
//
// 这一层要守的不是「字段有没有」，而是产品内核：
// 五堵墙必须各自带独立状态、必须能说明理由，而且**整份响应里不许出现任何分数**。
// 一旦有人加了 score/grade/health 这类聚合字段，这个测试就得挂。

import (
	"encoding/json"
	"strings"
	"testing"
)

var allowedStates = map[string]bool{
	"guarded":  true,
	"volatile": true,
	"breached": true,
	"silent":   true,
}

func TestBarrierEndpointReturnsFiveDistinctWalls(t *testing.T) {
	f := newFixture(t, nil)

	code, body := f.get(t, "/api/barrier")
	if code != 200 {
		t.Fatalf("GET /api/barrier = %d，期望 200", code)
	}

	raw, ok := body["barriers"]
	if !ok {
		t.Fatalf("响应缺 barriers 字段: %v", body)
	}
	list, ok := raw.([]any)
	if !ok {
		t.Fatalf("barriers 不是数组: %T", raw)
	}
	if len(list) != 5 {
		t.Fatalf("五堵墙必须都在，实际 %d 条", len(list))
	}

	seen := map[string]bool{}
	for _, item := range list {
		w, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("barrier 项不是对象: %T", item)
		}
		key, _ := w["key"].(string)
		cn, _ := w["cn"].(string)
		state, _ := w["state"].(string)
		desc, _ := w["desc"].(string)

		if key == "" || cn == "" || desc == "" {
			t.Errorf("每堵墙都要有 key/cn/desc，实际 %v", w)
		}
		if seen[key] {
			t.Errorf("墙 %s 重复出现", key)
		}
		seen[key] = true
		if !allowedStates[state] {
			t.Errorf("墙 %s 的状态 %q 不在四态里（guarded/volatile/breached/silent）", key, state)
		}
	}

	for _, key := range []string{
		"inquiry_id", "host", "platform", "generated_at", "conclusion",
		"sentence", "walls", "evidence", "evidence_summary", "next_steps",
	} {
		if _, ok := body[key]; !ok {
			t.Errorf("响应缺少同一张 Card 的字段 %q: %v", key, body)
		}
	}
}

// 产品内核：一个数字无法表达「网络波动、凭据静默、文件守住」三个同时成立的事实。
// 所以这份响应里不许有分数字段，一层都不许有。
func TestBarrierEndpointHasNoScoreAnywhere(t *testing.T) {
	f := newFixture(t, nil)
	_, body := f.get(t, "/api/barrier")

	blob, _ := json.Marshal(body)
	lower := strings.ToLower(string(blob))
	for _, banned := range []string{`"score"`, `"grade"`, `"health"`, `"risk_level"`, `"credit"`} {
		if strings.Contains(lower, banned) {
			t.Errorf("响应里出现聚合分字段 %s：%s", banned, blob)
		}
	}
}
