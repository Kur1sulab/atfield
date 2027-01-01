package api

// campaign.go —— 案件证据只读诊断端点（GET /api/campaign-evidence）。
//
// 把 internal/campaign 的 Kara manifest 适配器接到生产 HTTP 面：
//
//   - 只允许读取配置的允许根（默认 <Store.DataDir>/campaigns）内的
//     manifest。查询参数 ?manifest= 与配置默认值都按「相对允许根」解析，
//     并用 filepath.Rel 做包含性检查；空值、绝对路径、父目录穿越、反斜杠、
//     符号链接逃逸一律拒绝。HTTP 查询参数永远不会成为任意文件读取入口。
//   - 响应保留三个互不影响的独立诊断域（顶层键）：collectors 采集器健康、
//     persistence 快照落盘、campaign_evidence 案件证据适配器。
//   - manifest 失败返回 HTTP 200 + ok:false 诊断摘要（不把采集器健康翻成
//     不可用）；后续一次合法 manifest 读取成功即清除 evidence 错误。
//   - 路由表只注册 GET，其它方法由 ServeMux 返回 405。

import (
	"errors"
	"io/fs"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/campaign"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

// campaignEvidenceCounts 是 manifest 摘要的计数字段（读回 JSON 的 counts）。
type campaignEvidenceCounts struct {
	Verified  int `json:"verified"`
	Uncertain int `json:"uncertain"`
	Blocked   int `json:"blocked"`
	Evidence  int `json:"evidence"`
}

// campaignEvidenceResponse 是 /api/campaign-evidence 的响应信封。
//
// 三个诊断域（collectors / persistence / campaign_evidence）恒存在，
// 与 ok 值无关：证据失败只改本域，另外两个域原样透出存储层真实状态。
type campaignEvidenceResponse struct {
	OK                 bool                           `json:"ok"`
	Error              string                         `json:"error,omitempty"`
	ErrorCode          campaign.EvidenceErrorCode     `json:"error_code,omitempty"`
	DataNature         campaign.DataNature            `json:"data_nature"`
	EvidenceHashStatus campaign.EvidenceHashStatus    `json:"evidence_hash_status"`
	Counts             campaignEvidenceCounts         `json:"counts"`
	Collectors         map[string]store.CollectorStat `json:"collectors"`
	Persistence        store.SnapshotPersistence      `json:"persistence"`
	CampaignEvidence   *campaign.EvidenceAdapterState `json:"campaign_evidence,omitempty"`
}

// handleCampaignEvidence GET /api/campaign-evidence[?manifest=<相对允许根的路径>]。
//
// 每次请求都是一次证据适配器刷新尝试：结果折叠进 Server 持有的
// EvidenceAdapterState（失败清掉上一次摘要，成功清除错误码），
// 采集器健康与持久化状态只读透传、绝不被本次请求改写。
func (s *Server) handleCampaignEvidence(w http.ResponseWriter, r *http.Request) {
	if s.guard(w, r, "read") == nil {
		return
	}
	now := s.cfg.Now()
	raw := strings.TrimSpace(r.URL.Query().Get("manifest"))
	if raw == "" {
		raw = strings.TrimSpace(s.cfg.CampaignEvidenceManifest)
	}
	var state campaign.EvidenceAdapterState
	path, rerr := s.resolveCampaignEvidenceManifest(raw)
	if rerr != nil {
		summary := campaign.EvidenceSummary{EvidenceHashStatus: hashStatusForCode(rerr.Code)}
		state = s.recordCampaignEvidence(summary, rerr, now)
	} else {
		state = s.refreshCampaignEvidence(path, now)
	}
	writeJSON(w, http.StatusOK, s.buildCampaignEvidenceResponse(state))
}

// campaignEvidenceRoot 返回允许根（绝对、清理过）。
// 未配置 CampaignEvidenceRoot 时默认 <Store.DataDir>/campaigns。
func (s *Server) campaignEvidenceRoot() (string, *campaign.EvidenceError) {
	root := strings.TrimSpace(s.cfg.CampaignEvidenceRoot)
	if root == "" && s.cfg.Store != nil {
		if dd := strings.TrimSpace(s.cfg.Store.Config().DataDir); dd != "" {
			root = filepath.Join(dd, "campaigns")
		}
	}
	if root == "" {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "campaign evidence root is not configured"}
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "campaign evidence root is not usable", Err: err}
	}
	return filepath.Clean(abs), nil
}

// resolveCampaignEvidenceManifest 解析并校验一次请求的 manifest 参数：
// 必须是相对允许根的路径，且解析后（含符号链接）不越出允许根。
func (s *Server) resolveCampaignEvidenceManifest(raw string) (string, *campaign.EvidenceError) {
	root, eerr := s.campaignEvidenceRoot()
	if eerr != nil {
		return "", eerr
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path is empty"}
	}
	if strings.ContainsRune(raw, 0) {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path contains NUL"}
	}
	if strings.ContainsRune(raw, '\\') {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path contains a backslash"}
	}
	if filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path must be relative to the campaign root"}
	}
	candidate := filepath.Join(root, filepath.FromSlash(raw))
	if !withinCampaignRoot(root, candidate) {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path escapes the campaign root"}
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", &campaign.EvidenceError{Code: campaign.CodeManifestMissing, Detail: "campaign evidence root does not exist", Err: fs.ErrNotExist}
		}
		return "", &campaign.EvidenceError{Code: campaign.CodeManifestUnreadable, Detail: "campaign evidence root is not readable", Err: err}
	}
	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// 文件缺失交给 campaign.LoadKaraEvidenceManifest 统一分类（manifest_missing）。
			return candidate, nil
		}
		return "", &campaign.EvidenceError{Code: campaign.CodeManifestUnreadable, Detail: "manifest path is not readable", Err: err}
	}
	if !withinCampaignRoot(realRoot, realTarget) {
		return "", &campaign.EvidenceError{Code: campaign.CodeUnsafePath, Detail: "manifest path resolves outside the campaign root"}
	}
	return realTarget, nil
}

// withinCampaignRoot 以 filepath.Rel 做包含性检查（不接受根本身/越界）。
func withinCampaignRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// recordCampaignEvidence 把一次入口层拒绝折叠进适配器状态（只动证据域）。
func (s *Server) recordCampaignEvidence(summary campaign.EvidenceSummary, err error, at time.Time) campaign.EvidenceAdapterState {
	s.evidenceMu.Lock()
	defer s.evidenceMu.Unlock()
	s.evidence = s.evidence.Record(summary, err, at)
	return s.evidence
}

// refreshCampaignEvidence 只读加载 manifest 并折叠状态（只动证据域）。
func (s *Server) refreshCampaignEvidence(path string, at time.Time) campaign.EvidenceAdapterState {
	s.evidenceMu.Lock()
	defer s.evidenceMu.Unlock()
	s.evidence = s.evidence.Refresh(path, at)
	return s.evidence
}

// buildCampaignEvidenceResponse 组装三个独立域的只读响应。
func (s *Server) buildCampaignEvidenceResponse(state campaign.EvidenceAdapterState) campaignEvidenceResponse {
	diag := campaign.BuildDiagnostics(s.cfg.Store.Meta(), &state)
	out := campaignEvidenceResponse{
		EvidenceHashStatus: state.HashStatus,
		Collectors:         diag.Collectors,
		CampaignEvidence:   diag.CampaignEvidence,
	}
	if out.Collectors == nil {
		out.Collectors = map[string]store.CollectorStat{}
	}
	if diag.Persistence != nil {
		out.Persistence = *diag.Persistence
	}
	if state.Summary != nil {
		out.DataNature = state.Summary.DataNature
		out.Counts = campaignEvidenceCounts{
			Verified:  state.Summary.VerifiedCount,
			Uncertain: state.Summary.UncertainCount,
			Blocked:   state.Summary.BlockedCount,
			Evidence:  state.Summary.EvidenceCount,
		}
	}
	out.OK = state.ErrorCode == "" && state.LastError == "" &&
		state.Summary != nil && state.Summary.EvidenceHashStatus == campaign.HashStatusVerified
	if !out.OK {
		out.ErrorCode = state.ErrorCode
		if out.ErrorCode == "" {
			out.ErrorCode = campaign.CodeManifestUnreadable
		}
		out.Error = state.LastError
		if out.Error == "" {
			out.Error = string(out.ErrorCode)
		}
	}
	return out
}

func hashStatusForCode(code campaign.EvidenceErrorCode) campaign.EvidenceHashStatus {
	if code == campaign.CodeManifestMissing {
		return campaign.HashStatusMissing
	}
	return campaign.HashStatusUnverified
}
