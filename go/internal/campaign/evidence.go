// Package campaign 只读导入口径：Kara 案件证据 manifest -> 心之壁诊断摘要。
//
// 本包只做本地文件读取与校验：不执行任何命令、不发起网络请求、不写盘。
// 它把「Kara 案件证据是否可信」作为独立诊断域暴露，和下面两个域严格分开：
//
//   - 采集器健康   store.Meta.Collectors（权限/超时等通道失败）
//   - 快照持久化   store.Meta.Persistence（collectors.json 写盘失败）
//
// 案件 manifest 缺失、路径越界、哈希不符或数据性质不明时只更新案件证据
// 自身状态（EvidenceAdapterState），绝不把任何采集通道翻成不可用；反过来
// 采集器健康也不能清除案件证据错误，只有后续一次成功读取才能清除。
package campaign

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Kur1sulab/atfield/go/internal/store"
)

// ManifestSchema 是心之壁接受的 Kara 证据 manifest 唯一 schema 标识。
const ManifestSchema = "kara.evidence-manifest/v1"

const (
	maxManifestBytes   = 8 << 20
	maxEvidenceEntries = 10000
	maxCampaignIDLen   = 128
	maxSourceLen       = 64
	maxEntryPathLen    = 4096
	maxErrorRunes      = 512
)

// DataNature 声明案件数据来源性质。manifest 必须显式声明，未知值一律拒收，
// 绝不默认成「真实」或「合成」——两个方向的默认都会造成事故。
type DataNature string

const (
	DataNatureSyntheticLab DataNature = "synthetic_lab"
	DataNatureReal         DataNature = "real"
)

func knownDataNature(s string) bool {
	switch DataNature(s) {
	case DataNatureSyntheticLab, DataNatureReal:
		return true
	default:
		return false
	}
}

// EvidenceHashStatus 是证据哈希校验结果的受控词表。
//
//	verified   所有条目的大小与 sha256 均与 manifest 一致
//	mismatch   大小或 sha256 不一致（含读取期间变化）
//	missing    manifest / 条目文件 / 条目列表缺失
//	unverified 未走到哈希校验就已被拒绝（格式、数据性质、路径等）
type EvidenceHashStatus string

const (
	HashStatusVerified   EvidenceHashStatus = "verified"
	HashStatusMismatch   EvidenceHashStatus = "mismatch"
	HashStatusMissing    EvidenceHashStatus = "missing"
	HashStatusUnverified EvidenceHashStatus = "unverified"
)

// EvidenceErrorCode 是失败分类，供诊断层/答复卡显示，不回显任何绝对路径。
type EvidenceErrorCode string

const (
	CodeManifestMissing    EvidenceErrorCode = "manifest_missing"
	CodeManifestUnreadable EvidenceErrorCode = "manifest_unreadable"
	CodeManifestInvalid    EvidenceErrorCode = "manifest_invalid"
	CodeUnsafePath         EvidenceErrorCode = "unsafe_path"
	CodeEvidenceMissing    EvidenceErrorCode = "evidence_missing"
	CodeEvidenceUnreadable EvidenceErrorCode = "evidence_unreadable"
	CodeEvidenceHash       EvidenceErrorCode = "evidence_hash_mismatch"
	CodeEvidenceSize       EvidenceErrorCode = "evidence_size_mismatch"
	CodeUnknownDataNature  EvidenceErrorCode = "unknown_data_nature"
	CodeDataNatureMismatch EvidenceErrorCode = "data_nature_mismatch"
)

// EvidenceError 携带分类码与脱敏后的短描述。Error() 只输出分类码和相对
// 条目标识，不包含 manifest 的绝对路径或底层 err 文本（后者常带路径/凭据）。
type EvidenceError struct {
	Code   EvidenceErrorCode
	Detail string
	Err    error
}

func (e *EvidenceError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail == "" {
		return "campaign: " + string(e.Code)
	}
	return "campaign: " + string(e.Code) + ": " + e.Detail
}

func (e *EvidenceError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// EvidenceErrorCodeOf 取错误的分类码；非本包错误归为 manifest_unreadable。
func EvidenceErrorCodeOf(err error) EvidenceErrorCode {
	if err == nil {
		return ""
	}
	var ee *EvidenceError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return CodeManifestUnreadable
}

// EvidenceSummary 是 manifest 的只读摘要，可直接被诊断层消费（JSON 友好）。
//
// 所有字段均为显式保留：last_error 不带 omitempty，空字符串表示 manifest
// 明确声明无错误，与「缺字段」区分开。
type EvidenceSummary struct {
	Schema             string             `json:"schema"`
	CampaignID         string             `json:"campaign_id"`
	DataNature         DataNature         `json:"data_nature"`
	Profile            string             `json:"profile,omitempty"`
	VerifiedCount      int                `json:"verified_count"`
	UncertainCount     int                `json:"uncertain_count"`
	BlockedCount       int                `json:"blocked_count"`
	LastError          string             `json:"last_error"`
	EvidenceCount      int                `json:"evidence_count"`
	EvidenceHashStatus EvidenceHashStatus `json:"evidence_hash_status"`
}

// manifestWire 是 manifest 的严格 JSON 形状：未知字段、缺字段、错类型都拒收。
// 数值/字符串字段用指针以区分「缺字段」和零值。
type manifestWire struct {
	Schema         *string               `json:"schema"`
	CampaignID     *string               `json:"campaign_id"`
	DataNature     *string               `json:"data_nature"`
	Profile        *string               `json:"profile"`
	GeneratedAt    *string               `json:"generated_at"`
	VerifiedCount  *int                  `json:"verified_count"`
	UncertainCount *int                  `json:"uncertain_count"`
	BlockedCount   *int                  `json:"blocked_count"`
	LastError      *string               `json:"last_error"`
	Entries        *[]manifestEntryWire  `json:"entries"`
	Evidence       *[]manifestEntryWire  `json:"evidence"`
}

type manifestEntryWire struct {
	Path       *string `json:"path"`
	Size       *int64  `json:"size"`
	SHA256     *string `json:"sha256"`
	Source     *string `json:"source"`
	ObservedAt *string `json:"observed_at"`
	DataNature *string `json:"data_nature"`
}

// manifestEntry 是校验后用于哈希核对的条目。
type manifestEntry struct {
	Path       string
	Size       int64
	SHA256     string
	Source     string
	ObservedAt string
	DataNature DataNature
}

// LoadKaraEvidenceManifest 只读加载并校验 Kara 证据 manifest。
//
// 校验项：schema、campaign_id、data_nature（顶层与每个条目都要已知且一致）、
// verified_count / uncertain_count / blocked_count（必须存在且非负）、last_error
// （必须存在）、每个证据条目的路径包含、size 与 sha256。
//
// 任何失败都 fail closed：返回带分类码的 *EvidenceError 与带
// evidence_hash_status 的部分摘要；成功时摘要为 verified。函数不写任何文件。
func LoadKaraEvidenceManifest(path string) (EvidenceSummary, error) {
	summary := EvidenceSummary{EvidenceHashStatus: HashStatusUnverified}

	abs, eerr := resolveManifestPath(path)
	if eerr != nil {
		return summary, eerr
	}
	data, eerr := readManifestFile(abs)
	if eerr != nil {
		if eerr.Code == CodeManifestMissing {
			summary.EvidenceHashStatus = HashStatusMissing
		}
		return summary, eerr
	}
	wire, eerr := parseManifest(data)
	if eerr != nil {
		return summary, eerr
	}

	// schema / campaign_id / 可选元数据
	if wire.Schema == nil || *wire.Schema != ManifestSchema {
		return summary, invalidf("schema must be %q", ManifestSchema)
	}
	summary.Schema = ManifestSchema
	if wire.CampaignID == nil || !validCampaignID(*wire.CampaignID) {
		return summary, invalidf("campaign_id is missing or malformed")
	}
	summary.CampaignID = *wire.CampaignID
	if wire.Profile != nil {
		if !validToken(*wire.Profile, maxSourceLen, "") {
			return summary, invalidf("profile is malformed")
		}
		summary.Profile = *wire.Profile
	}
	if wire.GeneratedAt != nil && *wire.GeneratedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, *wire.GeneratedAt); err != nil {
			return summary, invalidf("generated_at is not RFC3339")
		}
	}

	// 数据性质：缺字段或未知值都拒收；synthetic_lab 原样保留。
	if wire.DataNature == nil || !knownDataNature(*wire.DataNature) {
		return summary, &EvidenceError{Code: CodeUnknownDataNature, Detail: "data_nature is missing or unknown"}
	}
	summary.DataNature = DataNature(*wire.DataNature)

	// 计数与 last_error：必须显式出现，禁止缺省成 0/空。
	if wire.VerifiedCount == nil || *wire.VerifiedCount < 0 {
		return summary, invalidf("verified_count is missing or negative")
	}
	if wire.UncertainCount == nil || *wire.UncertainCount < 0 {
		return summary, invalidf("uncertain_count is missing or negative")
	}
	if wire.BlockedCount == nil || *wire.BlockedCount < 0 {
		return summary, invalidf("blocked_count is missing or negative")
	}
	if wire.LastError == nil {
		return summary, invalidf("last_error is missing")
	}
	summary.VerifiedCount = *wire.VerifiedCount
	summary.UncertainCount = *wire.UncertainCount
	summary.BlockedCount = *wire.BlockedCount
	summary.LastError = cleanText(*wire.LastError)

	entries, eerr := selectEntries(wire)
	if eerr != nil {
		return summary, eerr
	}
	if len(entries) == 0 {
		summary.EvidenceHashStatus = HashStatusMissing
		return summary, &EvidenceError{Code: CodeEvidenceMissing, Detail: "manifest lists no evidence files"}
	}
	if len(entries) > maxEvidenceEntries {
		return summary, invalidf("manifest lists too many evidence files")
	}
	summary.EvidenceCount = len(entries)

	// 第一轮：只校验条目元数据（路径语法、数据性质一致等）。
	seen := make(map[string]struct{}, len(entries))
	validated := make([]manifestEntry, 0, len(entries))
	for i, raw := range entries {
		ent, eerr := validateEntryMeta(i, raw, summary.DataNature)
		if eerr != nil {
			return summary, eerr
		}
		if _, dup := seen[ent.Path]; dup {
			return summary, invalidf("duplicate evidence path %s", ent.Path)
		}
		seen[ent.Path] = struct{}{}
		validated = append(validated, ent)
	}

	// 条目相对路径的包含根：manifest 位于 <campaign>/evidence/manifest.json 时
	// 为 <campaign>（设计稿目录布局）；否则为 manifest 所在目录。
	root, err := filepath.EvalSymlinks(evidenceRoot(abs))
	if err != nil {
		return summary, &EvidenceError{Code: CodeManifestUnreadable, Detail: "manifest directory is not readable", Err: err}
	}

	// 第二轮：包含检查 + 大小/哈希核对。
	for _, ent := range validated {
		target := filepath.Join(root, filepath.FromSlash(ent.Path))
		if !within(root, target) {
			return summary, &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " escapes the campaign directory"}
		}
		real, err := filepath.EvalSymlinks(target)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				summary.EvidenceHashStatus = HashStatusMissing
				return summary, &EvidenceError{Code: CodeEvidenceMissing, Detail: "entry " + ent.Path + " is missing", Err: fs.ErrNotExist}
			}
			return summary, &EvidenceError{Code: CodeEvidenceUnreadable, Detail: "entry " + ent.Path + " is not readable", Err: err}
		}
		if !within(root, real) {
			return summary, &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " resolves outside the campaign directory"}
		}
		info, err := os.Lstat(real)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				summary.EvidenceHashStatus = HashStatusMissing
				return summary, &EvidenceError{Code: CodeEvidenceMissing, Detail: "entry " + ent.Path + " is missing", Err: fs.ErrNotExist}
			}
			return summary, &EvidenceError{Code: CodeEvidenceUnreadable, Detail: "entry " + ent.Path + " is not readable", Err: err}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return summary, &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " is a symlink"}
		}
		if !info.Mode().IsRegular() {
			return summary, &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " is not a regular file"}
		}
		if info.Size() != ent.Size {
			summary.EvidenceHashStatus = HashStatusMismatch
			return summary, &EvidenceError{Code: CodeEvidenceSize, Detail: "entry " + ent.Path + " size does not match the manifest"}
		}
		got, eerr := hashEvidenceFile(real, info, ent)
		if eerr != nil {
			switch eerr.Code {
			case CodeEvidenceMissing:
				summary.EvidenceHashStatus = HashStatusMissing
			case CodeEvidenceHash, CodeEvidenceSize:
				summary.EvidenceHashStatus = HashStatusMismatch
			}
			return summary, eerr
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(ent.SHA256)) != 1 {
			summary.EvidenceHashStatus = HashStatusMismatch
			return summary, &EvidenceError{Code: CodeEvidenceHash, Detail: "entry " + ent.Path + " sha256 does not match the manifest"}
		}
	}

	summary.EvidenceHashStatus = HashStatusVerified
	return summary, nil
}

// resolveManifestPath 规范化 manifest 入参：空、NUL、含 ".." 段一律拒收。
func resolveManifestPath(path string) (string, *EvidenceError) {
	if strings.TrimSpace(path) == "" {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: "manifest path is empty"}
	}
	if strings.ContainsRune(path, 0) {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: "manifest path contains NUL"}
	}
	for _, seg := range splitAny(path) {
		if seg == ".." {
			return "", &EvidenceError{Code: CodeUnsafePath, Detail: "manifest path contains parent traversal"}
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: "manifest path is not usable", Err: err}
	}
	return filepath.Clean(abs), nil
}

func splitAny(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
}

// evidenceRoot 给出条目相对路径的包含根（见 LoadKaraEvidenceManifest 注释）。
func evidenceRoot(manifestAbs string) string {
	dir := filepath.Dir(manifestAbs)
	if strings.EqualFold(filepath.Base(dir), "evidence") {
		return filepath.Dir(dir)
	}
	return dir
}

func readManifestFile(abs string) ([]byte, *EvidenceError) {
	linfo, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &EvidenceError{Code: CodeManifestMissing, Detail: "manifest file does not exist", Err: fs.ErrNotExist}
		}
		return nil, &EvidenceError{Code: CodeManifestUnreadable, Detail: "manifest file is not readable", Err: err}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, &EvidenceError{Code: CodeUnsafePath, Detail: "manifest is a symlink"}
	}
	if !linfo.Mode().IsRegular() {
		return nil, &EvidenceError{Code: CodeManifestInvalid, Detail: "manifest is not a regular file"}
	}
	if linfo.Size() > maxManifestBytes {
		return nil, &EvidenceError{Code: CodeManifestInvalid, Detail: "manifest exceeds the size limit"}
	}
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, &EvidenceError{Code: CodeManifestMissing, Detail: "manifest file does not exist", Err: fs.ErrNotExist}
		}
		return nil, &EvidenceError{Code: CodeManifestUnreadable, Detail: "manifest file is not readable", Err: err}
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, &EvidenceError{Code: CodeManifestUnreadable, Detail: "manifest file is not readable", Err: err}
	}
	if !os.SameFile(linfo, finfo) {
		return nil, &EvidenceError{Code: CodeUnsafePath, Detail: "manifest changed while opening"}
	}
	if finfo.Size() > maxManifestBytes {
		return nil, &EvidenceError{Code: CodeManifestInvalid, Detail: "manifest exceeds the size limit"}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, &EvidenceError{Code: CodeManifestUnreadable, Detail: "manifest file could not be read", Err: err}
	}
	if int64(len(data)) > maxManifestBytes {
		return nil, &EvidenceError{Code: CodeManifestInvalid, Detail: "manifest exceeds the size limit"}
	}
	if int64(len(data)) != finfo.Size() {
		return nil, &EvidenceError{Code: CodeUnsafePath, Detail: "manifest changed while reading"}
	}
	return data, nil
}

func parseManifest(data []byte) (manifestWire, *EvidenceError) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return manifestWire{}, invalidf("manifest must be a JSON object")
	}
	if err := rejectDuplicateKeys(trimmed); err != nil {
		return manifestWire{}, invalidf("manifest contains duplicate object keys")
	}
	var wire manifestWire
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return manifestWire{}, invalidf("manifest JSON is invalid, has wrong types, or has unknown fields")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return manifestWire{}, invalidf("manifest JSON has trailing content")
	}
	return wire, nil
}

// selectEntries 取 entries（或兼容别名 evidence）；两者同时出现视为歧义拒收。
func selectEntries(wire manifestWire) ([]manifestEntryWire, *EvidenceError) {
	if wire.Entries != nil && wire.Evidence != nil {
		return nil, invalidf("manifest must not declare both entries and evidence")
	}
	raw := wire.Entries
	if raw == nil {
		raw = wire.Evidence
	}
	if raw == nil {
		return nil, &EvidenceError{Code: CodeEvidenceMissing, Detail: "manifest has no evidence list"}
	}
	return *raw, nil
}

func validateEntryMeta(i int, ent manifestEntryWire, top DataNature) (manifestEntry, *EvidenceError) {
	idx := fmt.Sprintf("entry[%d]", i)
	fail := func(e *EvidenceError) (manifestEntry, *EvidenceError) { return manifestEntry{}, e }
	if ent.Path == nil {
		return fail(invalidf("%s path is missing", idx))
	}
	p, eerr := validateEntryPath(*ent.Path)
	if eerr != nil {
		return fail(eerr)
	}
	if ent.Size == nil || *ent.Size < 0 {
		return fail(invalidf("%s size is missing or negative", idx))
	}
	if ent.SHA256 == nil || !validSHA256(*ent.SHA256) {
		return fail(invalidf("%s sha256 is missing or malformed", idx))
	}
	if ent.Source == nil || !validToken(*ent.Source, maxSourceLen, "/") {
		return fail(invalidf("%s source is missing or malformed", idx))
	}
	if ent.ObservedAt == nil || *ent.ObservedAt == "" {
		return fail(invalidf("%s observed_at is missing", idx))
	}
	if _, err := time.Parse(time.RFC3339Nano, *ent.ObservedAt); err != nil {
		return fail(invalidf("%s observed_at is not RFC3339", idx))
	}
	if ent.DataNature == nil || !knownDataNature(*ent.DataNature) {
		return fail(&EvidenceError{Code: CodeUnknownDataNature, Detail: idx + " data_nature is missing or unknown"})
	}
	if DataNature(*ent.DataNature) != top {
		return fail(&EvidenceError{Code: CodeDataNatureMismatch, Detail: idx + " data_nature does not match the manifest"})
	}
	return manifestEntry{
		Path:       p,
		Size:       *ent.Size,
		SHA256:     strings.ToLower(*ent.SHA256),
		Source:     *ent.Source,
		ObservedAt: *ent.ObservedAt,
		DataNature: DataNature(*ent.DataNature),
	}, nil
}

// validateEntryPath 只接受 manifest 内的相对斜杠路径：禁止绝对路径、反斜杠、
// 盘符、~、控制字符，以及空段 / "." / ".." 段。
func validateEntryPath(p string) (string, *EvidenceError) {
	bad := func(detail string) (string, *EvidenceError) {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: detail}
	}
	if p == "" {
		return bad("evidence path is empty")
	}
	if len(p) > maxEntryPathLen {
		return bad("evidence path is too long")
	}
	if strings.ContainsRune(p, 0) {
		return bad("evidence path contains NUL")
	}
	if strings.ContainsRune(p, '\\') {
		return bad("evidence path contains a backslash")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") {
		return bad("evidence path must be relative")
	}
	if len(p) >= 2 && p[1] == ':' {
		c := p[0]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return bad("evidence path contains a drive prefix")
		}
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return bad("evidence path contains control characters")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return bad("evidence path contains an empty or traversal segment")
		}
	}
	if filepath.IsAbs(p) {
		return bad("evidence path is absolute")
	}
	return p, nil
}

func hashEvidenceFile(target string, info os.FileInfo, ent manifestEntry) (string, *EvidenceError) {
	f, err := os.Open(target)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", &EvidenceError{Code: CodeEvidenceMissing, Detail: "entry " + ent.Path + " is missing", Err: fs.ErrNotExist}
		}
		return "", &EvidenceError{Code: CodeEvidenceUnreadable, Detail: "entry " + ent.Path + " is not readable", Err: err}
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return "", &EvidenceError{Code: CodeEvidenceUnreadable, Detail: "entry " + ent.Path + " is not readable", Err: err}
	}
	if !os.SameFile(info, finfo) {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " changed while opening"}
	}
	if !finfo.Mode().IsRegular() {
		return "", &EvidenceError{Code: CodeUnsafePath, Detail: "entry " + ent.Path + " is not a regular file"}
	}
	if finfo.Size() != ent.Size {
		return "", &EvidenceError{Code: CodeEvidenceSize, Detail: "entry " + ent.Path + " size does not match the manifest"}
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", &EvidenceError{Code: CodeEvidenceUnreadable, Detail: "entry " + ent.Path + " could not be read", Err: err}
	}
	if n != ent.Size {
		return "", &EvidenceError{Code: CodeEvidenceSize, Detail: "entry " + ent.Path + " size changed while reading"}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func validSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validCampaignID(s string) bool {
	if s == "" || len(s) > maxCampaignIDLen {
		return false
	}
	return validToken(s, maxCampaignIDLen, "")
}

func validToken(s string, max int, extra string) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.' || r == ':':
		case extra != "" && strings.ContainsRune(extra, r):
		default:
			return false
		}
	}
	return true
}

// rejectDuplicateKeys 在解码前拒绝 JSON 对象里的重复键：encoding/json 默认
// 后者覆盖前者，同一份 manifest 写两个 data_nature 会让校验与实际生效值不一致。
func rejectDuplicateKeys(data []byte) error {
	type frame struct {
		isArray   bool
		expectKey bool
		keys      map[string]struct{}
	}
	var stack []frame
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				stack = append(stack, frame{expectKey: true, keys: map[string]struct{}{}})
			case '[':
				stack = append(stack, frame{isArray: true})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("unbalanced JSON")
				}
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && !stack[n-1].isArray {
					stack[n-1].expectKey = true
				}
			}
			continue
		}
		if len(stack) == 0 {
			continue
		}
		f := &stack[len(stack)-1]
		if f.isArray {
			continue
		}
		if f.expectKey {
			key, ok := tok.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, dup := f.keys[key]; dup {
				return errors.New("duplicate JSON object key")
			}
			f.keys[key] = struct{}{}
			f.expectKey = false
			continue
		}
		f.expectKey = true
	}
}

var (
	credentialRE = regexp.MustCompile(`(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|cookie|credential)(\s*[:=]\s*)[^\s,;]+`)
	bearerRE     = regexp.MustCompile(`(?i)\bBearer\s+[^\s,;]+`)
)

// cleanText 归一 manifest 自由文本（last_error）：去控制字符、脱敏凭据形状、
// 截断到固定长度。普通错误文本原样保留。
func cleanText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := bearerRE.ReplaceAllString(b.String(), "Bearer [redacted]")
	out = credentialRE.ReplaceAllString(out, "$1$2[redacted]")
	out = strings.TrimSpace(out)
	runes := []rune(out)
	if len(runes) > maxErrorRunes {
		out = string(runes[:maxErrorRunes])
	}
	return out
}

func invalidf(format string, args ...any) *EvidenceError {
	detail := fmt.Sprintf(format, args...)
	if utf8.RuneCountInString(detail) > maxErrorRunes {
		detail = string([]rune(detail)[:maxErrorRunes])
	}
	return &EvidenceError{Code: CodeManifestInvalid, Detail: detail}
}

// EvidenceAdapterState 是案件证据适配器自身的只读诊断状态。
//
// 与采集器健康/快照持久化严格分离：
//   - 失败只写本结构的 LastError/ErrorCode/HashStatus，并清掉 Summary，
//     不保留上一次有效摘要冒充当前证据；
//   - 后续一次成功读取清除 LastError/ErrorCode 并更新 LastSuccess；
//   - 采集器/持久化的错误与本结构互不影响。
type EvidenceAdapterState struct {
	LastAttempt float64            `json:"last_attempt,omitempty"`
	LastSuccess float64            `json:"last_success,omitempty"`
	LastError   string             `json:"last_error,omitempty"`
	ErrorCode   EvidenceErrorCode  `json:"error_code,omitempty"`
	HashStatus  EvidenceHashStatus `json:"evidence_hash_status,omitempty"`
	Summary     *EvidenceSummary   `json:"summary,omitempty"`
}

// Record 是纯函数：把一次 manifest 读取结果折叠进状态并返回新值。
// 成功但摘要不是 verified 也按失败处理（fail closed）。
func (s EvidenceAdapterState) Record(summary EvidenceSummary, err error, at time.Time) EvidenceAdapterState {
	next := s
	ts := tsOf(at)
	next.LastAttempt = ts
	if err == nil && summary.EvidenceHashStatus != HashStatusVerified {
		err = &EvidenceError{Code: CodeEvidenceHash, Detail: "summary evidence hash status is not verified"}
	}
	if err != nil {
		next.LastError = cleanText(err.Error())
		next.ErrorCode = EvidenceErrorCodeOf(err)
		if summary.EvidenceHashStatus != "" {
			next.HashStatus = summary.EvidenceHashStatus
		} else {
			next.HashStatus = HashStatusUnverified
		}
		next.Summary = nil
		return next
	}
	cp := summary
	next.Summary = &cp
	next.LastSuccess = ts
	next.LastError = ""
	next.ErrorCode = ""
	next.HashStatus = summary.EvidenceHashStatus
	return next
}

// Refresh 只读加载 path 并返回折叠后的新状态，不修改接收者。
func (s EvidenceAdapterState) Refresh(path string, at time.Time) EvidenceAdapterState {
	summary, err := LoadKaraEvidenceManifest(path)
	return s.Record(summary, err, at)
}

func tsOf(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

// Diagnostics 是加性只读诊断投影：三个失败域各占独立 JSON 键。
//
//	collectors        采集器健康（原样来自 store.Meta.Collectors）
//	persistence       健康快照落盘状态（原样来自 store.Meta.Persistence）
//	campaign_evidence Kara 案件证据适配器状态
type Diagnostics struct {
	Collectors       map[string]store.CollectorStat `json:"collectors"`
	Persistence      *store.SnapshotPersistence     `json:"persistence,omitempty"`
	CampaignEvidence *EvidenceAdapterState          `json:"campaign_evidence,omitempty"`
}

// BuildDiagnostics 复制采集器健康与持久化状态并单独附上案件证据状态。
// 不合并、不互相清除，也不向调用方暴露共享引用。
func BuildDiagnostics(meta store.Meta, evidence *EvidenceAdapterState) Diagnostics {
	out := Diagnostics{Collectors: make(map[string]store.CollectorStat, len(meta.Collectors))}
	for name, stat := range meta.Collectors {
		out.Collectors[name] = stat
	}
	if p := meta.Persistence; p.LastAttempt > 0 || p.LastSuccess > 0 || p.LastError != "" {
		cp := p
		out.Persistence = &cp
	}
	if evidence != nil {
		cp := *evidence
		if evidence.Summary != nil {
			s := *evidence.Summary
			cp.Summary = &s
		}
		out.CampaignEvidence = &cp
	}
	return out
}
