// Package blindspot normalises a silent or missing observation into a
// first-class BlindspotInquiry. It classifies why evidence is missing and
// states what can be probed next. It never scores risk and never turns a
// zero-signal window into a guarded state.
package blindspot

import (
	"strings"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

// Reason is the normalised cause of a blindspot. Exactly four values are part
// of the contract.
type Reason string

const (
	ReasonPermissionDenied  Reason = "permission_denied"
	ReasonCollectionMissing Reason = "collection_missing"
	ReasonTimeout           Reason = "timeout"
	ReasonUnchanged         Reason = "unchanged"
)

// EvidenceState describes what the evidence base currently supports. None of
// these values is "guarded": missing evidence cannot establish safety.
type EvidenceState string

const (
	StateBlocked    EvidenceState = "blocked"
	StateMissing    EvidenceState = "missing"
	StateTimedOut   EvidenceState = "timed_out"
	StateZeroSignal EvidenceState = "zero_signal"
)

// Collector is the safe projection of one collector observation needed to
// classify a coverage gap. It carries no raw command output or payload.
type Collector struct {
	Name      string
	Probed    bool
	Available bool
	Runs      int64
	Errors    int64
	Reason    string
}

// BlindspotInquiry is the domain object shared by the JSON card, the Markdown
// receipt, and the CLI --answer output.
type BlindspotInquiry struct {
	Wall          model.WallKind `json:"wall"`
	Collector     string         `json:"collector,omitempty"`
	Reason        Reason         `json:"reason"`
	Impact        string         `json:"impact"`
	NextProbe     string         `json:"next_probe"`
	EvidenceState EvidenceState  `json:"evidence_state"`
	Detail        string         `json:"detail,omitempty"`
}

// LooksLikePermission reports whether a collector reason describes missing
// read permission rather than a missing channel or timeout. It must only read
// the real failure detail: a collector *name* (e.g. "privileged") is not
// evidence of a permission failure.
func LooksLikePermission(reason string) bool {
	s := strings.ToLower(reason)
	// 「权限位异常」说的是二进制文件模式位坏了（缺 eslogger / 不可执行），
	// 不是缺少只读权限；先剔除再匹配，避免把坏二进制误报成 permission_denied。
	s = strings.ReplaceAll(s, "权限位", "")
	for _, part := range []string{"permission", "权限", "root", "not privileged", "disk access", "授权", "not permitted"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// LooksLikeTimeout reports whether a collector reason describes a timeout.
func LooksLikeTimeout(reason string) bool {
	s := strings.ToLower(reason)
	for _, part := range []string{"timeout", "timed out", "deadline exceeded", "超时"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// Classify maps one collector's observation to a normalised reason. An empty
// result means the collector produced a complete observation and is not a
// coverage gap itself.
func Classify(c Collector, present bool) Reason {
	if !present {
		return ReasonCollectionMissing
	}
	if LooksLikeTimeout(c.Reason) {
		return ReasonTimeout
	}
	if LooksLikePermission(c.Reason) {
		return ReasonPermissionDenied
	}
	if !c.Available {
		return ReasonCollectionMissing
	}
	if !c.Probed || c.Runs == 0 || c.Errors > 0 {
		return ReasonCollectionMissing
	}
	return ""
}

// LegacyType derives the legacy model.BlindspotType from the same normalized
// Reason used by BlindspotInquiry. Keeping one mapping prevents timeout and
// permission gaps from being reported as contradictory types in the two lists.
func LegacyType(reason Reason) model.BlindspotType {
	switch reason {
	case ReasonPermissionDenied:
		return model.BlindspotPermissionInsufficient
	case ReasonTimeout:
		return model.BlindspotObservationIncomplete
	case ReasonCollectionMissing:
		return model.BlindspotCollectionUncovered
	default:
		return ""
	}
}

// ForCollector builds the inquiry for a collector that failed to provide a
// complete observation for wall. present=false means the required collector
// was not registered at all.
func ForCollector(wall model.WallKind, name string, present bool, c Collector) BlindspotInquiry {
	reason := Classify(c, present)
	if reason == "" {
		reason = ReasonCollectionMissing
	}
	inq := BlindspotInquiry{
		Wall:      wall,
		Collector: name,
		Reason:    reason,
		Detail:    c.Reason,
	}
	switch reason {
	case ReasonPermissionDenied:
		inq.Impact = "该墙缺少只读采集权限，当前窗口没有可用观测；不能把未见事件读成守住。"
		inq.NextProbe = "检查该墙采集通道的只读权限（所需特权 / 完全磁盘访问）后重新运行答题卡。"
		inq.EvidenceState = StateBlocked
	case ReasonTimeout:
		inq.Impact = "该墙的采集在窗口内超时，样本不完整；不能用这次结果判断守住。"
		inq.NextProbe = "排查卡住的采集通道、缩小采集范围或提高超时后重新自检并重跑答题卡。"
		inq.EvidenceState = StateTimedOut
	default:
		inq.Impact = "该墙没有采集通道形成观测覆盖；这部分是空白，空白不是守住。"
		inq.NextProbe = "启用或补齐覆盖该墙的采集通道后重新自检并重跑答题卡。"
		inq.EvidenceState = StateMissing
	}
	return inq
}

// Unchanged builds the inquiry for a wall whose required collectors all ran
// cleanly but observed zero signal in this window. Zero signal is silence, not
// proof of a guarded boundary.
func Unchanged(wall model.WallKind) BlindspotInquiry {
	return BlindspotInquiry{
		Wall:          wall,
		Reason:        ReasonUnchanged,
		Impact:        "采集器在运行但当前窗口零信号；零信号只说明没看见，不等于守住。",
		NextProbe:     "延长观测窗口或触发一次可控的正面校验后重新运行答题卡。",
		EvidenceState: StateZeroSignal,
	}
}
