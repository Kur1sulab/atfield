package blindspot

import (
	"testing"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

func TestClassifyFourReasons(t *testing.T) {
	cases := []struct {
		name    string
		present bool
		c       Collector
		want    Reason
	}{
		{"absent", false, Collector{Name: "persistence"}, ReasonCollectionMissing},
		{"permission", true, Collector{Name: "authlog", Probed: true, Available: false, Reason: "需要 root 权限"}, ReasonPermissionDenied},
		{"timeout_unavailable", true, Collector{Name: "logstream", Probed: true, Available: false, Reason: "自检超时（8s）"}, ReasonTimeout},
		{"timeout_error", true, Collector{Name: "privileged", Probed: true, Available: true, Runs: 1, Errors: 1, Reason: "i/o timeout"}, ReasonTimeout},
		{"unavailable", true, Collector{Name: "network", Probed: true, Available: false}, ReasonCollectionMissing},
		{"incomplete", true, Collector{Name: "process", Probed: false, Available: true}, ReasonCollectionMissing},
		{"complete", true, Collector{Name: "process", Probed: true, Available: true, Runs: 1}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.c, tc.present); got != tc.want {
				t.Fatalf("Classify = %q，期望 %q", got, tc.want)
			}
		})
	}
}

func TestLegacyTypeMapping(t *testing.T) {
	cases := map[Reason]model.BlindspotType{
		ReasonPermissionDenied:  model.BlindspotPermissionInsufficient,
		ReasonTimeout:           model.BlindspotObservationIncomplete,
		ReasonCollectionMissing: model.BlindspotCollectionUncovered,
	}
	for reason, want := range cases {
		if got := LegacyType(reason); got != want {
			t.Fatalf("LegacyType(%s) = %q，期望 %q", reason, got, want)
		}
	}
}

// collector 名称 privileged 不是权限证据：只有真实 failure reason 才能触发
// permission_denied；缺 eslogger / 泛化不可用文案必须落 collection_missing。
func TestPrivilegedNameIsNotPermissionEvidence(t *testing.T) {
	for _, reason := range []string{"privileged", "采集通道 privileged 当前不可用"} {
		if LooksLikePermission(reason) {
			t.Fatalf("通道名 privileged 不能单独当权限证据：%q", reason)
		}
	}
	for _, reason := range []string{
		"系统无 /usr/bin/eslogger（EndpointSecurity 订阅需要 macOS 11+）",
		"/usr/bin/eslogger 不可执行（权限位异常）",
		"采集通道 privileged 当前不可用",
	} {
		got := Classify(Collector{Name: "privileged", Probed: true, Available: false, Reason: reason}, true)
		if got != ReasonCollectionMissing {
			t.Fatalf("privileged 非权限原因 %q 分类=%q，期望 collection_missing", reason, got)
		}
	}
	for _, reason := range []string{
		"需要 root 与 Full Disk Access：EndpointSecurity 只允许 root 建 ES client",
		"需要 root 权限",
		"eslogger 授权失败（系统设置 → 隐私与安全性 → 完全磁盘访问 里勾选 atfieldd）",
	} {
		got := Classify(Collector{Name: "privileged", Probed: true, Available: false, Reason: reason}, true)
		if got != ReasonPermissionDenied {
			t.Fatalf("真实权限错误 %q 分类=%q，期望 permission_denied", reason, got)
		}
	}
}

func TestForCollectorAndUnchangedStayOutOfGuarded(t *testing.T) {
	permission := ForCollector(model.WallCredentials, "authlog", true, Collector{Name: "authlog", Reason: "需要 root 权限"})
	if permission.Reason != ReasonPermissionDenied || permission.EvidenceState != StateBlocked {
		t.Fatalf("permission inquiry 分类错误: %+v", permission)
	}
	for _, inq := range []BlindspotInquiry{
		permission,
		ForCollector(model.WallFile, "persistence", false, Collector{}),
		ForCollector(model.WallSignal, "logstream", true, Collector{Name: "logstream", Reason: "超时"}),
		Unchanged(model.WallProcess),
	} {
		if inq.Impact == "" || inq.NextProbe == "" {
			t.Fatalf("问询缺少 impact/next_probe: %+v", inq)
		}
		if inq.EvidenceState == "guarded" || inq.EvidenceState == "safe" {
			t.Fatalf("盲区问询不得写成守住: %+v", inq)
		}
	}
	zero := Unchanged(model.WallProcess)
	if zero.Reason != ReasonUnchanged || zero.EvidenceState != StateZeroSignal {
		t.Fatalf("零信号必须记 unchanged / zero_signal: %+v", zero)
	}
}
