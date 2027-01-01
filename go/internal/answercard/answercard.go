// Package answercard builds the short, evidence-first emergency receipt.
//
// It deliberately keeps wall state, evidence, and blindspots separate. A quiet
// wall is not promoted to guarded merely because no event was observed.
package answercard

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/blindspot"
	"github.com/Kur1sulab/atfield/go/internal/model"
	"github.com/Kur1sulab/atfield/go/internal/store"
)

// Conclusion is the only conclusion vocabulary exposed by the receipt.
type Conclusion string

const (
	ConclusionCanSayGuarded    Conclusion = "能说守住"
	ConclusionCannotSayGuarded Conclusion = "不能说守住"
	ConclusionInsufficient     Conclusion = "证据不足"
)

// CollectorObservation is a safe projection of a collector run. It intentionally
// has no raw command output, event payload, or credential-bearing field.
type CollectorObservation struct {
	Name      string `json:"name"`
	Mode      string `json:"mode,omitempty"`
	Interval  string `json:"interval,omitempty"`
	Probed    bool   `json:"probed"`
	Available bool   `json:"available"`
	Runs      int64  `json:"runs"`
	Errors    int64  `json:"errors"`
	Reason    string `json:"reason,omitempty"`
}

// Wall is one independent boundary in this inquiry.
type Wall struct {
	Kind   model.WallKind  `json:"kind"`
	State  model.WallState `json:"state"`
	Reason string          `json:"reason"`
}

// Evidence is a safe, reproducible reference to a trace. It contains no raw
// event payload, command line, actor, address, or credential value.
type Evidence struct {
	Ref        string         `json:"ref"`
	EventID    string         `json:"event_id,omitempty"`
	At         time.Time      `json:"at"`
	Wall       model.WallKind `json:"wall"`
	What       string         `json:"what"`
	SourceFile string         `json:"source_file,omitempty"`
	SourceLine int            `json:"source_line,omitempty"`
}

// Input is the only data needed to build a card.
type Input struct {
	Host        string
	Platform    string
	GeneratedAt time.Time
	Collectors  []CollectorObservation
	Events      []model.Event
	Findings    []*model.Finding
	// SnapshotPersistence 健康快照（collectors.json）的落盘状态（只读诊断）。
	// nil 表示当前来源没有落盘尝试（--now 现场卡 / 只读回放）。
	SnapshotPersistence *store.SnapshotPersistence
}

// Card is both the JSON representation and the source for the Markdown receipt.
type Card struct {
	InquiryID          string                       `json:"inquiry_id"`
	Host               string                       `json:"host"`
	Platform           string                       `json:"platform,omitempty"`
	GeneratedAt        time.Time                    `json:"generated_at"`
	Conclusion         Conclusion                   `json:"conclusion"`
	Sentence           string                       `json:"sentence"`
	Walls              []Wall                       `json:"walls"`
	Evidence           []Evidence                   `json:"evidence"`
	EvidenceSummary    EvidenceSummary              `json:"evidence_summary"`
	Blindspots         []model.Blindspot            `json:"blindspots"`
	BlindspotInquiries []blindspot.BlindspotInquiry `json:"blindspot_inquiries"`
	NextSteps          []string                     `json:"next_steps"`
	// SnapshotPersistence 是加性诊断字段：健康快照写盘失败时可在 JSON 与
	// Markdown 里观察，成功写入后 last_error 清除。不影响既有字段与盲区语义。
	SnapshotPersistence *store.SnapshotPersistence `json:"snapshot_persistence,omitempty"`
}

var sensitiveAssignment = regexp.MustCompile(`(?i)(password|passwd|token|secret|api[_-]?key|authorization|cookie|credential)(\s*[:=]\s*)[^\s,;]+`)
var sensitiveHeader = regexp.MustCompile(`(?i)\b(authorization|cookie)\s*[:=]\s*(?:Bearer\s+)?[^\r\n,;]+`)
var sensitiveBearer = regexp.MustCompile(`(?i)\bBearer\s+[^\s,;]+`)

// SafeText removes credential-shaped values before a string can enter a card.
// Card construction otherwise uses only controlled metadata, but this guard is
// also applied to probe errors because platform tools may return arbitrary text.
func SafeText(s string) string {
	// Mask complete authorization/cookie headers first. Header values can contain
	// spaces after an already-redacted marker; masking only the first token would
	// leave the remainder of the credential in a probe error.
	s = sensitiveHeader.ReplaceAllString(s, "[redacted]")
	// Mask bearer credentials in free-form text as well.
	s = sensitiveBearer.ReplaceAllString(s, "Bearer [redacted]")
	s = sensitiveAssignment.ReplaceAllString(s, `$1$2[redacted]`)
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		default:
			return r
		}
	}, s)
	return strings.TrimSpace(s)
}

var wallOrder = []model.WallKind{
	model.WallProcess,
	model.WallFile,
	model.WallNetwork,
	model.WallCredentials,
	model.WallSignal,
}

var requiredCollectors = map[model.WallKind][]string{
	model.WallProcess:     {"process"},
	model.WallFile:        {"integrity", "persistence"},
	model.WallNetwork:     {"network"},
	model.WallCredentials: {"session", "authlog"},
	model.WallSignal:      {"logstream", "privileged"},
}

var wallNames = map[model.WallKind]string{
	model.WallProcess:     "进程墙",
	model.WallFile:        "文件墙",
	model.WallNetwork:     "网络墙",
	model.WallCredentials: "凭据墙",
	model.WallSignal:      "信号墙",
}

// Build turns one frozen observation window into a card. It never computes a
// score and it never lets a missing collector become a guarded state.
func Build(in Input) Card {
	if in.GeneratedAt.IsZero() {
		in.GeneratedAt = time.Now()
	}
	if in.Host == "" {
		in.Host = "本机"
	}
	card := Card{
		InquiryID:          fmt.Sprintf("inquiry-%d", in.GeneratedAt.UnixNano()),
		Host:               SafeText(in.Host),
		Platform:           SafeText(in.Platform),
		GeneratedAt:        in.GeneratedAt,
		Walls:              make([]Wall, 0, len(wallOrder)),
		Blindspots:         make([]model.Blindspot, 0, len(wallOrder)),
		BlindspotInquiries: make([]blindspot.BlindspotInquiry, 0, len(wallOrder)),
		NextSteps:          []string{},
	}
	if in.SnapshotPersistence != nil {
		p := *in.SnapshotPersistence
		p.LastError = SafeText(p.LastError)
		card.SnapshotPersistence = &p
	}

	collectors := make(map[string]CollectorObservation, len(in.Collectors))
	for _, c := range in.Collectors {
		c.Name = SafeText(c.Name)
		c.Reason = SafeText(c.Reason)
		collectors[c.Name] = c
	}

	// Record the basis for each wall before imposing any display limit. A
	// candidate's role also determines whether it can represent its wall.
	strongestByWall := make(map[model.WallKind]evidenceRole, len(wallOrder))
	traceCounts := make(map[model.WallKind]int, len(wallOrder))
	eventsByID := make(map[string]model.Event, len(in.Events))
	candidates := make([]evidenceCandidate, 0, len(in.Events)+len(in.Findings))
	addEvidence := func(e Evidence, role evidenceRole) {
		candidates = append(candidates, evidenceCandidate{Evidence: e, role: role})
		if role > strongestByWall[e.Wall] {
			strongestByWall[e.Wall] = role
		}
	}
	for _, event := range in.Events {
		if event.EID != "" {
			eventsByID[event.EID] = event
		}
		wall := EventWall(event)
		// A positive check is not a trace, even at critical severity.
		if isGuardProof(event) {
			addEvidence(evidenceFromEvent(event, wall), evidenceGuardProof)
			continue
		}
		traceCounts[wall]++
		addEvidence(evidenceFromEvent(event, wall), traceRole(event.Severity, event.Kind))
	}
	for _, finding := range in.Findings {
		if finding == nil {
			continue
		}
		wall := FindingWall(*finding)
		addEvidence(evidenceFromFinding(*finding, wall, eventsByID[finding.EventID]), traceRole(finding.Severity, finding.RuleID))
	}

	breached, uncertain := false, false
	for _, wall := range wallOrder {
		basis := strongestByWall[wall]
		blind, inquiries := coverageGaps(wall, requiredCollectors[wall], collectors)
		card.Blindspots = append(card.Blindspots, blind...)
		card.BlindspotInquiries = append(card.BlindspotInquiries, inquiries...)

		state := model.WallStateSilent
		reason := "没有足够观测证明该墙守住"
		if basis == evidenceBreach {
			state = model.WallStateBreached
			reason = "当前窗口存在可引用的穿透痕迹"
			breached = true
		} else if basis == evidenceTrace {
			state = model.WallStateVolatile
			reason = fmt.Sprintf("当前窗口记录 %d 条该墙痕迹，尚未满足穿透判据", traceCounts[wall])
			uncertain = true
		} else if len(blind) > 0 {
			state = model.WallStateSilent
			reason = "没有足够观测证明该墙守住；盲区见未知"
			uncertain = true
		} else if basis == evidenceGuardProof {
			state = model.WallStateGuarded
			reason = "当前窗口有正面校验记录，未见越界痕迹"
		} else {
			// 采集器在跑、窗口内零信号：这是静默，不是守住。
			state = model.WallStateSilent
			reason = "采集器已运行但当前窗口零信号；零信号只说明没看见，不等于守住"
			uncertain = true
			card.BlindspotInquiries = append(card.BlindspotInquiries, blindspot.Unchanged(wall))
		}
		card.Walls = append(card.Walls, Wall{Kind: wall, State: state, Reason: reason})
	}

	switch {
	case breached:
		card.Conclusion = ConclusionCannotSayGuarded
		card.Sentence = "至少一堵墙已有穿透痕迹，不能说守住；先封存证据并确认影响范围。"
	case uncertain:
		card.Conclusion = ConclusionInsufficient
		card.Sentence = "当前没有足够证据说守住；先补齐未知项并复核波动边界。"
	default:
		card.Conclusion = ConclusionCanSayGuarded
		card.Sentence = "五堵墙均有当前窗口覆盖，未见越界痕迹；结论仅适用于已覆盖范围。"
	}
	card.Evidence = displayEvidence(candidates)
	card.EvidenceSummary = EvidenceSummary{
		Total:       len(candidates),
		Displayed:   len(card.Evidence),
		Undisplayed: len(candidates) - len(card.Evidence),
	}
	card.NextSteps = nextSteps(card)
	return card
}

func coverageGaps(wall model.WallKind, names []string, collectors map[string]CollectorObservation) ([]model.Blindspot, []blindspot.BlindspotInquiry) {
	var out []model.Blindspot
	var inquiries []blindspot.BlindspotInquiry
	seen := map[string]bool{}
	seenInquiry := map[string]bool{}
	appendInquiry := func(inq blindspot.BlindspotInquiry) {
		inq.Detail = SafeText(inq.Detail)
		inq.Impact = SafeText(inq.Impact)
		inq.NextProbe = SafeText(inq.NextProbe)
		inq.Collector = SafeText(inq.Collector)
		key := string(inq.Wall) + "|" + string(inq.Reason) + "|" + inq.Collector
		if seenInquiry[key] {
			return
		}
		seenInquiry[key] = true
		inquiries = append(inquiries, inq)
	}
	for _, name := range names {
		appendGap := func(present bool, observed blindspot.Collector, fallback string) {
			inq := blindspot.ForCollector(wall, name, present, observed)
			if inq.Detail == "" {
				inq.Detail = fallback
			}
			legacyType := blindspot.LegacyType(inq.Reason)
			if legacyType == "" {
				return
			}
			appendBlindspot(&out, seen, model.Blindspot{
				Type:   legacyType,
				Reason: inq.Detail,
				Wall:   wall,
			})
			appendInquiry(inq)
		}
		c, ok := collectors[name]
		if !ok {
			appendGap(false, blindspot.Collector{Name: name}, fmt.Sprintf("覆盖该墙的采集通道 %s 未登记", name))
			continue
		}
		observed := blindspot.Collector{
			Name: c.Name, Probed: c.Probed, Available: c.Available,
			Runs: c.Runs, Errors: c.Errors, Reason: c.Reason,
		}
		if !c.Available {
			if observed.Reason == "" {
				observed.Reason = fmt.Sprintf("采集通道 %s 当前不可用", name)
			}
			appendGap(true, observed, observed.Reason)
			continue
		}
		if !c.Probed || c.Runs == 0 || c.Errors > 0 {
			if observed.Reason == "" {
				observed.Reason = fmt.Sprintf("采集通道 %s 在当前窗口未形成完整观测", name)
			}
			appendGap(true, observed, observed.Reason)
		}
	}
	return out, inquiries
}

func appendBlindspot(out *[]model.Blindspot, seen map[string]bool, b model.Blindspot) {
	b.Reason = SafeText(b.Reason)
	key := string(b.Type) + "|" + string(b.Wall)
	if seen[key] {
		return
	}
	seen[key] = true
	*out = append(*out, b)
}

func traceRole(severity, kind string) evidenceRole {
	if model.SeverityRank(severity) >= model.SeverityRank("critical") || knownBreachKind(kind) {
		return evidenceBreach
	}
	return evidenceTrace
}

func knownBreachKind(kind string) bool {
	kind = strings.ToLower(kind)
	for _, prefix := range []string{"fileless.", "priv.escalate", "cred.setuid", "cred.seteuid", "defense.log_cleared", "persistence.suspicious"} {
		if strings.HasPrefix(kind, prefix) {
			return true
		}
	}
	return false
}

// isGuardProof 只认正面记录：采集器显式写下「验过且通过」。
// 零信号不在其列 —— 那是静默。
func isGuardProof(ev model.Event) bool {
	switch strings.ToLower(strings.TrimSpace(ev.Kind)) {
	case "check_ok", "verify.ok", "guard.ok":
		return true
	}
	if ev.Subject == nil {
		return false
	}
	v, ok := ev.Subject["verdict"]
	if !ok {
		return false
	}
	s, ok := v.(string)
	return ok && strings.EqualFold(strings.TrimSpace(s), "ok")
}

// EventWall maps an event to exactly one wall for the receipt.
func EventWall(event model.Event) model.WallKind {
	kind := strings.ToLower(event.Kind + " " + event.Source)
	switch {
	case strings.Contains(kind, "network"), strings.HasPrefix(kind, "net."), strings.Contains(kind, "connection"):
		return model.WallNetwork
	case strings.Contains(kind, "process"), strings.HasPrefix(kind, "proc."):
		return model.WallProcess
	case strings.Contains(kind, "file"), strings.Contains(kind, "persist"), strings.Contains(kind, "integrity"), strings.Contains(kind, "fileless"):
		return model.WallFile
	case strings.Contains(kind, "cred"), strings.Contains(kind, "auth"), strings.Contains(kind, "session"), strings.Contains(kind, "priv"):
		return model.WallCredentials
	default:
		return model.WallSignal
	}
}

// FindingWall maps a finding without exposing its detail or actor.
func FindingWall(f model.Finding) model.WallKind {
	kind := strings.ToLower(f.RuleID + " " + f.Name + " " + strings.Join(f.Tags, " "))
	switch {
	case strings.Contains(kind, "network"), strings.Contains(kind, "ndr"), strings.Contains(kind, "external"):
		return model.WallNetwork
	case strings.Contains(kind, "process"), strings.Contains(kind, "execution"):
		return model.WallProcess
	case strings.Contains(kind, "file"), strings.Contains(kind, "persist"), strings.Contains(kind, "integrity"):
		return model.WallFile
	case strings.Contains(kind, "cred"), strings.Contains(kind, "auth"), strings.Contains(kind, "priv"):
		return model.WallCredentials
	default:
		return model.WallSignal
	}
}

func evidenceFromEvent(event model.Event, wall model.WallKind) Evidence {
	row := Evidence{
		Ref:     "event:" + SafeText(event.EID),
		EventID: SafeText(event.EID),
		At:      time.Unix(int64(event.TS), 0),
		Wall:    wall,
		What:    fmt.Sprintf("采集器 %s 记录 %s 事件（严重度 %s）", SafeText(event.Source), SafeText(event.Kind), SafeText(event.Severity)),
	}
	row.SourceFile, row.SourceLine = eventSource(event)
	return row
}

func eventSource(event model.Event) (string, int) {
	file := SafeText(event.SourceFile)
	line := event.SourceLine
	if file == "" {
		if v, ok := event.Subject["source_file"].(string); ok {
			file = SafeText(v)
		}
	}
	if line <= 0 {
		switch v := event.Subject["source_line"].(type) {
		case int:
			line = v
		case float64:
			line = int(v)
		}
	}
	return file, line
}

func evidenceFromFinding(finding model.Finding, wall model.WallKind, source model.Event) Evidence {
	at := finding.TS
	if at <= 0 {
		at = finding.LastTS
	}
	row := Evidence{
		Ref:  "finding:" + SafeText(finding.ID),
		At:   time.Unix(int64(at), 0),
		Wall: wall,
		What: fmt.Sprintf("规则 %s 命中（严重度 %s）", SafeText(finding.RuleID), SafeText(finding.Severity)),
	}
	if finding.EventID != "" && source.EID == finding.EventID {
		row.EventID = SafeText(finding.EventID)
		row.What += "；事件 " + row.EventID
		row.SourceFile, row.SourceLine = eventSource(source)
	}
	if row.SourceFile == "" {
		if v, ok := finding.Subject["source_file"].(string); ok {
			row.SourceFile = SafeText(v)
		}
	}
	if row.SourceLine <= 0 {
		switch v := finding.Subject["source_line"].(type) {
		case int:
			row.SourceLine = v
		case float64:
			row.SourceLine = int(v)
		}
	}
	return row
}

func nextSteps(card Card) []string {
	steps := make([]string, 0, len(card.BlindspotInquiries)+2)
	seen := map[string]bool{}
	// 下一步探测文字直接来自同一批 BlindspotInquiry.NextProbe，
	// 这样 JSON / Markdown / CLI 的 next_probe 与「下一步」不会各说各话。
	for _, inquiry := range card.BlindspotInquiries {
		step := SafeText(inquiry.NextProbe)
		if step != "" && !seen[step] {
			seen[step] = true
			steps = append(steps, step)
		}
	}
	for _, wall := range card.Walls {
		if wall.State == model.WallStateVolatile {
			step := fmt.Sprintf("复核%s的证据链，确认是否升级为穿透", WallLabel(wall.Kind))
			if !seen[step] {
				seen[step] = true
				steps = append(steps, step)
			}
		}
		if wall.State == model.WallStateBreached {
			step := fmt.Sprintf("先封存%s相关证据，再确认影响范围；动作需人工批准", WallLabel(wall.Kind))
			if !seen[step] {
				seen[step] = true
				steps = append(steps, step)
			}
		}
	}
	if len(steps) == 0 {
		steps = append(steps, "在同一证据窗口内再次运行答题卡，确认覆盖仍然有效")
	}
	return steps
}

// WallLabel returns the stable Chinese label used by the Markdown card and UI.
func WallLabel(w model.WallKind) string {
	if name, ok := wallNames[w]; ok {
		return name
	}
	return string(w)
}

// StateLabel is deliberately textual; the four states must not collapse into a color or score.
func StateLabel(s model.WallState) string {
	switch s {
	case model.WallStateGuarded:
		return "守住"
	case model.WallStateVolatile:
		return "波动"
	case model.WallStateBreached:
		return "穿透"
	case model.WallStateSilent:
		return "静默"
	default:
		return string(s)
	}
}

// BlindspotTypeLabel makes the three enum values readable without changing their JSON form.
func BlindspotTypeLabel(t model.BlindspotType) string {
	switch t {
	case model.BlindspotObservationIncomplete:
		return "观测不全"
	case model.BlindspotPermissionInsufficient:
		return "权限不足"
	case model.BlindspotCollectionUncovered:
		return "采集未覆盖"
	default:
		return string(t)
	}
}

// Markdown renders exactly four ordered sections after the title: conclusion,
// evidence, unknown, and next steps.
func (c Card) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 心之壁 · 应急答题卡\n\n")
	fmt.Fprintf(&b, "- 问诊：`%s`\n- 主机：`%s`\n- 生成时间：`%s`\n", SafeText(c.InquiryID), SafeText(c.Host), c.GeneratedAt.Format(time.RFC3339))
	if p := c.SnapshotPersistence; p != nil && (p.LastError != "" || p.LastAttempt > 0 || p.LastSuccess > 0) {
		fmt.Fprintf(&b, "- 健康快照持久化：%s\n", snapshotPersistenceText(p))
	}
	b.WriteString("\n## 结论\n\n")
	fmt.Fprintf(&b, "**%s**\n\n%s\n\n", c.Conclusion, SafeText(c.Sentence))
	b.WriteString("### 五堵墙\n\n")
	for _, wall := range c.Walls {
		fmt.Fprintf(&b, "- **%s**：**%s** — %s\n", WallLabel(wall.Kind), StateLabel(wall.State), SafeText(wall.Reason))
	}
	b.WriteString("\n## 证据\n\n")
	summary := c.EvidenceSummary
	fmt.Fprintf(&b, "本次输入窗口：总计 %d 条；显示 %d 条；未显示 %d 条。\n\n", summary.Total, summary.Displayed, summary.Undisplayed)
	if summary.Undisplayed > 0 {
		fmt.Fprintf(&b, "结论基于本次输入全量判定；清单最多展示 %d 条。每堵有记录的墙先保留一条代表引用，再优先补入符合穿透判据的记录，剩余名额取最新记录。所选条目按时间升序展示。\n\n", evidenceDisplayLimit)
	}
	if len(c.Evidence) == 0 {
		b.WriteString("- 当前窗口没有可引用痕迹。\n")
	} else {
		for _, evidence := range c.Evidence {
			fmt.Fprintf(&b, "- `%s` · %s · %s · %s", SafeText(evidence.Ref), evidence.At.Format(time.RFC3339), WallLabel(evidence.Wall), SafeText(evidence.What))
			if evidence.EventID != "" {
				fmt.Fprintf(&b, " · 事件 id `%s`", SafeText(evidence.EventID))
			}
			if evidence.SourceFile != "" {
				fmt.Fprintf(&b, " · 文件 `%s`", SafeText(evidence.SourceFile))
				if evidence.SourceLine > 0 {
					fmt.Fprintf(&b, " 第 %d 行", evidence.SourceLine)
				}
			} else if evidence.SourceLine > 0 {
				fmt.Fprintf(&b, " · 第 %d 行", evidence.SourceLine)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("\n<section data-blindspot>\n\n## 未知\n\n")
	if len(c.Blindspots) == 0 {
		if len(c.BlindspotInquiries) == 0 {
			b.WriteString("- 本次运行未登记盲区。\n")
		} else {
			b.WriteString("- 本次运行没有登记采集缺口；静默原因与下一步探测见下方问询。\n")
		}
	} else {
		for _, blindspot := range c.Blindspots {
			fmt.Fprintf(&b, "- **%s** · %s · %s\n", WallLabel(blindspot.Wall), BlindspotTypeLabel(blindspot.Type), SafeText(blindspot.Reason))
		}
	}
	if len(c.BlindspotInquiries) > 0 {
		b.WriteString("\n盲区问询（BlindspotInquiry）：\n\n")
		for _, inquiry := range c.BlindspotInquiries {
			fmt.Fprintf(&b, "- **%s** · 原因 `%s` · 证据状态 `%s`", WallLabel(inquiry.Wall), inquiry.Reason, inquiry.EvidenceState)
			if inquiry.Collector != "" {
				fmt.Fprintf(&b, " · 通道 `%s`", SafeText(inquiry.Collector))
			}
			b.WriteByte('\n')
			fmt.Fprintf(&b, "  - 影响：%s\n", SafeText(inquiry.Impact))
			fmt.Fprintf(&b, "  - 下一步探测：%s\n", SafeText(inquiry.NextProbe))
		}
	}
	b.WriteString("\n</section>\n\n## 下一步\n\n")
	for i, step := range c.NextSteps {
		fmt.Fprintf(&b, "%d. %s\n", i+1, SafeText(step))
	}
	return b.String()
}

// WriteMarkdown writes the same receipt without adding any metadata to logs.
func (c Card) WriteMarkdown(w io.Writer) error {
	if w == nil {
		return fmt.Errorf("answercard: nil writer")
	}
	_, err := io.WriteString(w, c.Markdown())
	return err
}

// snapshotPersistenceText 把快照持久化状态压成一行诊断文案。
// 错误文本在 store 侧已脱敏成固定分类，这里再过一遍 SafeText 兜底。
func snapshotPersistenceText(p *store.SnapshotPersistence) string {
	if p == nil {
		return ""
	}
	if p.LastError != "" {
		return fmt.Sprintf("写入失败 — %s（最近尝试 %s；最近成功 %s）；采集通道可用性仍按采集器健康判定",
			SafeText(p.LastError), snapshotTS(p.LastAttempt), snapshotTS(p.LastSuccess))
	}
	return fmt.Sprintf("正常（最近成功 %s）", snapshotTS(p.LastSuccess))
}

func snapshotTS(ts float64) string {
	if ts <= 0 {
		return "尚无"
	}
	return time.Unix(int64(ts), 0).Format(time.RFC3339)
}
