// Package answercard builds the short, evidence-first emergency receipt.
//
// It deliberately keeps wall state, evidence, and blindspots separate. A quiet
// wall is not promoted to guarded merely because no event was observed.
package answercard

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/model"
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
	Ref  string         `json:"ref"`
	At   time.Time      `json:"at"`
	Wall model.WallKind `json:"wall"`
	What string         `json:"what"`
}

// Input is the only data needed to build a card.
type Input struct {
	Host        string
	Platform    string
	GeneratedAt time.Time
	Collectors  []CollectorObservation
	Events      []model.Event
	Findings    []*model.Finding
}

// Card is both the JSON representation and the source for the Markdown receipt.
type Card struct {
	InquiryID   string            `json:"inquiry_id"`
	Host        string            `json:"host"`
	Platform    string            `json:"platform,omitempty"`
	GeneratedAt time.Time         `json:"generated_at"`
	Conclusion  Conclusion        `json:"conclusion"`
	Sentence    string            `json:"sentence"`
	Walls       []Wall            `json:"walls"`
	Evidence    []Evidence        `json:"evidence"`
	Blindspots  []model.Blindspot `json:"blindspots"`
	NextSteps   []string          `json:"next_steps"`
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
		InquiryID:   fmt.Sprintf("inquiry-%d", in.GeneratedAt.UnixNano()),
		Host:        SafeText(in.Host),
		Platform:    SafeText(in.Platform),
		GeneratedAt: in.GeneratedAt,
		Walls:       make([]Wall, 0, len(wallOrder)),
		Evidence:    make([]Evidence, 0, len(in.Events)+len(in.Findings)),
		Blindspots:  make([]model.Blindspot, 0, len(wallOrder)),
		NextSteps:   []string{},
	}

	collectors := make(map[string]CollectorObservation, len(in.Collectors))
	for _, c := range in.Collectors {
		c.Name = SafeText(c.Name)
		c.Reason = SafeText(c.Reason)
		collectors[c.Name] = c
	}

	eventsByWall := make(map[model.WallKind][]model.Event, len(wallOrder))
	for _, event := range in.Events {
		wall := EventWall(event)
		eventsByWall[wall] = append(eventsByWall[wall], event)
		card.Evidence = append(card.Evidence, evidenceFromEvent(event, wall))
	}
	for _, finding := range in.Findings {
		if finding == nil {
			continue
		}
		wall := FindingWall(*finding)
		card.Evidence = append(card.Evidence, evidenceFromFinding(*finding, wall))
	}
	sort.SliceStable(card.Evidence, func(i, j int) bool { return card.Evidence[i].At.Before(card.Evidence[j].At) })
	if len(card.Evidence) > 50 {
		card.Evidence = card.Evidence[len(card.Evidence)-50:]
	}

	breached, uncertain := false, false
	for _, wall := range wallOrder {
		observed := eventsByWall[wall]
		// 「没看见」和「看见没发生」是两件不同的事：
		// 零信号只能推出静默，守住必须由正面校验记录证明。
		traces, proofs := splitGuardProofs(observed)
		blind := coverageBlindspot(wall, requiredCollectors[wall], collectors)
		for _, b := range blind {
			card.Blindspots = append(card.Blindspots, b)
		}

		state := model.WallStateSilent
		reason := "没有足够观测证明该墙守住"
		if hasBreach(traces, in.Findings, wall) {
			state = model.WallStateBreached
			reason = "当前窗口存在可引用的穿透痕迹"
			breached = true
		} else if len(traces) > 0 || hasFinding(in.Findings, wall) {
			state = model.WallStateVolatile
			reason = fmt.Sprintf("当前窗口记录 %d 条该墙痕迹，尚未满足穿透判据", len(traces))
			uncertain = true
		} else if len(blind) > 0 {
			state = model.WallStateSilent
			reason = "没有足够观测证明该墙守住；盲区见未知"
			uncertain = true
		} else if hasGuardProof(proofs) {
			state = model.WallStateGuarded
			reason = "当前窗口有正面校验记录，未见越界痕迹"
		} else {
			// 采集器在跑、窗口内零信号：这是静默，不是守住。
			state = model.WallStateSilent
			reason = "采集器已运行但当前窗口零信号；零信号只说明没看见，不等于守住"
			uncertain = true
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
	card.NextSteps = nextSteps(card)
	return card
}

func coverageBlindspot(wall model.WallKind, names []string, collectors map[string]CollectorObservation) []model.Blindspot {
	var out []model.Blindspot
	seen := map[string]bool{}
	for _, name := range names {
		c, ok := collectors[name]
		if !ok {
			appendBlindspot(&out, seen, model.Blindspot{
				Type:   model.BlindspotCollectionUncovered,
				Reason: fmt.Sprintf("覆盖该墙的采集通道 %s 未登记", name),
				Wall:   wall,
			})
			continue
		}
		if !c.Available {
			typ := model.BlindspotCollectionUncovered
			if permissionReason(c.Reason) {
				typ = model.BlindspotPermissionInsufficient
			}
			reason := c.Reason
			if reason == "" {
				reason = fmt.Sprintf("采集通道 %s 当前不可用", name)
			}
			appendBlindspot(&out, seen, model.Blindspot{Type: typ, Reason: reason, Wall: wall})
			continue
		}
		if !c.Probed || c.Runs == 0 || c.Errors > 0 {
			reason := c.Reason
			if reason == "" {
				reason = fmt.Sprintf("采集通道 %s 在当前窗口未形成完整观测", name)
			}
			appendBlindspot(&out, seen, model.Blindspot{
				Type:   model.BlindspotObservationIncomplete,
				Reason: reason,
				Wall:   wall,
			})
		}
	}
	return out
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

func permissionReason(s string) bool {
	s = strings.ToLower(s)
	for _, part := range []string{"permission", "权限", "root", "privileged", "disk access", "授权", "not permitted"} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func hasBreach(events []model.Event, findings []*model.Finding, wall model.WallKind) bool {
	for _, event := range events {
		if model.SeverityRank(event.Severity) >= model.SeverityRank("critical") || knownBreachKind(event.Kind) {
			return true
		}
	}
	for _, finding := range findings {
		if finding != nil && FindingWall(*finding) == wall && (model.SeverityRank(finding.Severity) >= model.SeverityRank("critical") || knownBreachKind(finding.RuleID)) {
			return true
		}
	}
	return false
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

func hasFinding(findings []*model.Finding, wall model.WallKind) bool {
	for _, finding := range findings {
		if finding != nil && FindingWall(*finding) == wall {
			return true
		}
	}
	return false
}

// splitGuardProofs 把「痕迹」和「正面校验记录」分开。
//
// 一条 check_ok / verdict=ok 的事件证明的是「这条边界本轮被验过且通过」，
// 它同时也会落进该墙的事件列表里；如果不分开，它会被当成一条痕迹
// 直接把墙顶成 volatile，守住就永远推不出来。
func splitGuardProofs(events []model.Event) (traces, proofs []model.Event) {
	for _, ev := range events {
		if isGuardProof(ev) {
			proofs = append(proofs, ev)
			continue
		}
		traces = append(traces, ev)
	}
	return traces, proofs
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

// hasGuardProof 判断该墙本轮是否至少留下一条正面校验记录。
func hasGuardProof(proofs []model.Event) bool { return len(proofs) > 0 }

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
	return Evidence{
		Ref:  "event:" + SafeText(event.EID),
		At:   time.Unix(int64(event.TS), 0),
		Wall: wall,
		What: fmt.Sprintf("采集器 %s 记录 %s 事件（严重度 %s）", SafeText(event.Source), SafeText(event.Kind), SafeText(event.Severity)),
	}
}

func evidenceFromFinding(finding model.Finding, wall model.WallKind) Evidence {
	at := finding.TS
	if at <= 0 {
		at = finding.LastTS
	}
	return Evidence{
		Ref:  "finding:" + SafeText(finding.ID),
		At:   time.Unix(int64(at), 0),
		Wall: wall,
		What: fmt.Sprintf("规则 %s 命中（严重度 %s）", SafeText(finding.RuleID), SafeText(finding.Severity)),
	}
}

func nextSteps(card Card) []string {
	steps := make([]string, 0, len(card.Blindspots)+2)
	seen := map[string]bool{}
	for _, b := range card.Blindspots {
		var step string
		switch b.Type {
		case model.BlindspotPermissionInsufficient:
			step = fmt.Sprintf("检查%s的只读采集权限后重新运行答题卡", WallLabel(b.Wall))
		case model.BlindspotCollectionUncovered:
			step = fmt.Sprintf("启用或补齐覆盖%s的采集通道后重新运行答题卡", WallLabel(b.Wall))
		default:
			step = fmt.Sprintf("补齐%s的观测窗口后重新运行答题卡", WallLabel(b.Wall))
		}
		if !seen[step] {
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
	fmt.Fprintf(&b, "- 问诊：`%s`\n- 主机：`%s`\n- 生成时间：`%s`\n\n", SafeText(c.InquiryID), SafeText(c.Host), c.GeneratedAt.Format(time.RFC3339))
	b.WriteString("## 结论\n\n")
	fmt.Fprintf(&b, "**%s**\n\n%s\n\n", c.Conclusion, SafeText(c.Sentence))
	b.WriteString("### 五堵墙\n\n")
	for _, wall := range c.Walls {
		fmt.Fprintf(&b, "- **%s**：**%s** — %s\n", WallLabel(wall.Kind), StateLabel(wall.State), SafeText(wall.Reason))
	}
	b.WriteString("\n## 证据\n\n")
	if len(c.Evidence) == 0 {
		b.WriteString("- 当前窗口没有可引用痕迹。\n")
	} else {
		for _, evidence := range c.Evidence {
			fmt.Fprintf(&b, "- `%s` · %s · %s · %s\n", SafeText(evidence.Ref), evidence.At.Format(time.RFC3339), WallLabel(evidence.Wall), SafeText(evidence.What))
		}
	}
	b.WriteString("\n## 未知\n\n")
	if len(c.Blindspots) == 0 {
		b.WriteString("- 本次运行未登记盲区。\n")
	} else {
		for _, blindspot := range c.Blindspots {
			fmt.Fprintf(&b, "- **%s** · %s · %s\n", WallLabel(blindspot.Wall), BlindspotTypeLabel(blindspot.Type), SafeText(blindspot.Reason))
		}
	}
	b.WriteString("\n## 下一步\n\n")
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
