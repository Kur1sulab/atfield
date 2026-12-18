package main

import (
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/api"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

// 契约清单里的每条可比端点，都必须真的注册在 Go 路由表上。
//
// 这条测试防的是「清单写了、路由没注册」：如果 contractEndpoints 里
// 多写一个 /api/foo，对拍会把它记成「Go 缺路由」，但那是清单错，
// 不是实现缺——两种红必须能分开。
func TestContractEndpointsExistInGoRoutes(t *testing.T) {
	st, err := store.New(store.Config{MemoryOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := api.New(api.Config{
		Store:   st,
		Version: contractVersion,
		Now:     func() time.Time { return time.Unix(1735689602, 0) },
	})
	have := make(map[string]bool)
	for _, r := range srv.Routes() {
		have[r.Method+" "+r.Path] = true
	}
	for _, ep := range contractEndpoints() {
		if ep.NotComparable != "" {
			continue
		}
		key := ep.Method + " " + ep.Path
		if !have[key] {
			t.Errorf("契约清单里的 %s 没有注册在 Go 路由表上", key)
		}
	}
}

// /api/answer 的不可对拍理由必须说实话：Python 旧壳既没有 /api/answer，
// 也没有 --answer CLI；不能说「Python 的 --answer 只在 CLI」。
func TestAnswerNotComparableReasonMatchesPythonSurface(t *testing.T) {
	found := false
	for _, ep := range contractEndpoints() {
		if ep.ID != "answer" {
			continue
		}
		found = true
		if ep.NotComparable == "" {
			t.Fatal("/api/answer 必须登记为不可对拍")
		}
		for _, falseClaim := range []string{"Python 的 --answer", "Python 侧 --answer", "Python --answer"} {
			if strings.Contains(ep.NotComparable, falseClaim) {
				t.Fatalf("/api/answer 不可对拍理由含失实表述 %q: %s", falseClaim, ep.NotComparable)
			}
		}
		if !strings.Contains(ep.NotComparable, "/api/answer") || !strings.Contains(ep.NotComparable, "Go") {
			t.Fatalf("/api/answer 不可对拍理由需说明 Python 无此端点、Go 新增: %s", ep.NotComparable)
		}
	}
	if !found {
		t.Fatal("契约清单缺少 answer 端点")
	}
}

// 报告段落的抽取口径：只认 "## " 二级标题，正文/代码块里的 # 不算。
func TestMarkdownHeadings(t *testing.T) {
	body := "# 标题\n\n## 一、态势结论\n正文 # 不是标题\n### 子标题\n## 二、健康度\n"
	got := markdownHeadings(body)
	want := []string{"## 一、态势结论", "## 二、健康度"}
	if len(got) != len(want) {
		t.Fatalf("标题 = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("标题[%d] = %q，期望 %q", i, got[i], want[i])
		}
	}
	if strings.Contains(strings.Join(got, "|"), "###") {
		t.Fatalf("三级标题被误当成段落：%v", got)
	}
}
