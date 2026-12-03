package detect

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/Kur1sulab/atfield/go/internal/model"
)

const defaultCorrelateWindow = 1200.0

// CorrelatorConfig controls attack-chain correlation. Zero values use the
// Python correlator defaults.
type CorrelatorConfig struct {
	Window    float64
	MinStages int
	Now       func() float64
}

type chainStage struct {
	Name string
	Tags map[string]struct{}
	Hint string
}

type chainTemplate struct {
	ID       string
	Title    string
	Severity string
	Stages   []chainStage
	Advice   string
	Summary  string
}

var chainTemplates = []chainTemplate{
	{
		ID: "CHAIN-001", Title: "植入链：执行 → 持久化 → 外联", Severity: "critical",
		Stages: []chainStage{
			{Name: "初始执行", Tags: tagSet("execution"), Hint: "落地/执行可疑载荷"},
			{Name: "建立持久化", Tags: tagSet("persistence"), Hint: "写入 launchd/登录项常驻"},
			{Name: "对外通信", Tags: tagSet("command_control"), Hint: "与外部地址建立通道"},
		},
		Advice:  "这是最典型的完整入侵链条：先落地、再常驻、最后回连。立即断外联 → 固化证据 → 清理常驻项 → 排查同源投放。",
		Summary: "对手已经完成从落地到常驻再到外联的完整闭环，主机应视为已失陷。",
	},
	{
		ID: "CHAIN-002", Title: "凭据外泄链：凭据访问 → 对外通信", Severity: "critical",
		Stages: []chainStage{
			{Name: "读取凭据", Tags: tagSet("credential_access"), Hint: "触达私钥/钥匙串/Cookie"},
			{Name: "数据外发", Tags: tagSet("command_control"), Hint: "对外建立连接"},
		},
		Advice:  "在任何清理动作之前，先假定凭据已泄露：轮换 SSH 密钥、云 AK/SK、浏览器会话，并审计这些凭据的后续使用。",
		Summary: "凭据被读取后紧接着发生对外通信，数据或凭据可能已经外流。",
	},
	{
		ID: "CHAIN-003", Title: "爆破得手链：认证失败爆发 → 登录成功", Severity: "critical",
		Stages: []chainStage{
			{Name: "认证失败爆发", Tags: tagSet("credential_access"), Hint: "口令喷洒/爆破"},
			{Name: "登录成功", Tags: tagSet("initial_access"), Hint: "来自异常来源的会话"},
		},
		Advice:  "立刻核实登录来源 IP 与账户；如非本人操作，先踢会话、再改口令、最后查该账户落地了什么。",
		Summary: "短时间内先出现密集认证失败，随后出现成功登录——高度符合口令爆破得手。",
	},
	{
		ID: "CHAIN-004", Title: "防御规避链：削弱防护 → 执行载荷", Severity: "high",
		Stages: []chainStage{
			{Name: "削弱防护", Tags: tagSet("defense_evasion"), Hint: "关闭 SIP/Gatekeeper/EDR 或绕过签名"},
			{Name: "执行载荷", Tags: tagSet("execution"), Hint: "在降防护状态下执行"},
		},
		Advice:  "攻击者先拆防线再动手，说明是有计划的入侵而非误操作；重点排查降防护之后写入的所有文件。",
		Summary: "防护被削弱后紧接着出现可疑执行，符合「先拆防线再落地」的操作顺序。",
	},
	{
		ID: "CHAIN-005", Title: "侦察推进链：主机踩点 → 横向/外联", Severity: "high",
		Stages: []chainStage{
			{Name: "主机侦察", Tags: tagSet("discovery"), Hint: "聚集的信息收集命令"},
			{Name: "横向或外联", Tags: tagSet("lateral_movement", "command_control"), Hint: "扫描/建连"},
		},
		Advice:  "侦察之后建立连接通常意味着在找下一跳或回传数据；封禁对端并检查同网段其他主机。",
		Summary: "先密集踩点、后大量建连，是横向移动的典型前奏。",
	},
	{
		ID: "CHAIN-006", Title: "持久访问链：完整性篡改 → 常驻项落地", Severity: "critical",
		Stages: []chainStage{
			{Name: "篡改安全配置", Tags: tagSet("integrity"), Hint: "authorized_keys/hosts/防火墙被改"},
			{Name: "写入常驻项", Tags: tagSet("persistence"), Hint: "launchd/登录项"},
		},
		Advice:  "同时改动授权文件与常驻项，意在长期驻留；按「已被植入持久访问」处置，回滚配置并轮换密钥。",
		Summary: "安全配置被篡改且伴随常驻项写入，属于持久化后门手法。",
	},
}

func tagSet(tags ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		out[tag] = struct{}{}
	}
	return out
}

type Correlator struct {
	mu        sync.Mutex
	window    float64
	minStages int
	now       func() float64
	byActor   map[string][]model.Finding
	fired     map[string]float64
	seen      map[string]struct{}
}

// NewCorrelator constructs a stateful correlator. Findings are retained per
// actor so successive batches can complete a chain, just like Python's deque.
func NewCorrelator(cfg CorrelatorConfig) *Correlator {
	window := cfg.Window
	if window <= 0 {
		window = defaultCorrelateWindow
	}
	minStages := cfg.MinStages
	if minStages <= 0 {
		minStages = 2
	}
	now := cfg.Now
	if now == nil {
		now = wallClock
	}
	return &Correlator{
		window: window, minStages: minStages, now: now,
		byActor: make(map[string][]model.Finding), fired: make(map[string]float64),
		seen: make(map[string]struct{}),
	}
}

// Ingest correlates findings by actor and preserves template order. A finding
// can satisfy only a stage at or after the previous matched stage.
func (c *Correlator) Ingest(findings []model.Finding) []model.Incident {
	if c == nil || len(findings) == 0 {
		return []model.Incident{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byActor == nil {
		c.byActor = make(map[string][]model.Finding)
	}
	if c.fired == nil {
		c.fired = make(map[string]float64)
	}
	if c.seen == nil {
		c.seen = make(map[string]struct{})
	}
	ordered := append([]model.Finding(nil), findings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return findingTS(ordered[i]) < findingTS(ordered[j])
	})
	incidents := make([]model.Incident, 0)
	for _, finding := range ordered {
		key := findingKey(finding)
		if _, exists := c.seen[key]; exists {
			continue
		}
		c.seen[key] = struct{}{}
		actor := finding.Actor
		if actor == "" {
			actor = "host"
		}
		finding.Actor = actor
		dq := c.byActor[actor]
		dq = append(dq, finding)
		if len(dq) > 200 {
			dq = dq[len(dq)-200:]
		}
		c.byActor[actor] = dq
		for _, template := range chainTemplates {
			if incident, ok := c.try(template, actor, dq); ok {
				incidents = append(incidents, incident)
			}
		}
	}
	c.prune()
	return incidents
}

func (c *Correlator) try(template chainTemplate, actor string, findings []model.Finding) (model.Incident, bool) {
	now := c.now()
	recent := make([]model.Finding, 0, len(findings))
	for _, finding := range findings {
		ts := findingTS(finding)
		if now-ts <= c.window {
			recent = append(recent, finding)
		}
	}
	if len(recent) < len(template.Stages) || len(template.Stages) < c.minStages {
		return model.Incident{}, false
	}

	stages := make([]model.IncidentStage, 0, len(template.Stages))
	cursor := 0.0
	for _, stage := range template.Stages {
		var hit *model.Finding
		for i := range recent {
			finding := &recent[i]
			ts := findingTS(*finding)
			if ts < cursor || !hasAnyTag(finding.Tags, stage.Tags) {
				continue
			}
			hit = finding
			break
		}
		if hit == nil {
			return model.Incident{}, false
		}
		cursor = findingTS(*hit)
		stages = append(stages, model.IncidentStage{
			Stage: stage.Name, Hint: stage.Hint, RuleID: hit.RuleID,
			RuleName: hit.Name, Severity: hit.Severity, Detail: hit.Detail,
			TS: findingTS(*hit), Actor: actor, FindingID: hit.ID,
		})
	}

	key := template.ID + "|" + actor
	firedAt, fired := c.fired[key]
	if fired && now-firedAt < c.window {
		return model.Incident{}, false
	}
	c.fired[key] = now

	severity := template.Severity
	for _, stage := range stages {
		if model.SeverityRank(stage.Severity) > model.SeverityRank(severity) {
			severity = stage.Severity
		}
	}
	firstSeen := stages[0].TS
	lastSeen := stages[len(stages)-1].TS
	span := math.Max(1, lastSeen-firstSeen)
	score := float64(map[string]int{"info": 10, "low": 25, "medium": 45, "high": 70, "critical": 90}[severity])
	score += math.Min(10, float64(len(stages))*2.5) - math.Max(0, span/c.window)*5
	if score > 100 {
		score = 100
	}
	findingsIDs := make([]string, 0, len(stages))
	for _, stage := range stages {
		findingsIDs = append(findingsIDs, stage.FindingID)
	}
	return model.Incident{
		ID:         incidentID(),
		TemplateID: template.ID,
		Title:      template.Title,
		Severity:   severity,
		TS:         lastSeen,
		Findings:   findingsIDs,
		Summary:    template.Summary,
		Advice:     template.Advice,
		Stages:     stages,
		Host:       actor,
		Actor:      actor,
		FirstSeen:  firstSeen,
		LastSeen:   lastSeen,
		Score:      score,
	}, true
}

func (c *Correlator) prune() {
	if len(c.byActor) <= 400 {
		return
	}
	cutoff := c.now() - c.window*2
	for actor, findings := range c.byActor {
		if len(findings) == 0 || findingTS(findings[len(findings)-1]) < cutoff {
			delete(c.byActor, actor)
		}
	}
}

func hasAnyTag(tags []string, wanted map[string]struct{}) bool {
	for _, tag := range tags {
		if _, ok := wanted[tag]; ok {
			return true
		}
	}
	return false
}

func findingKey(f model.Finding) string {
	if f.ID != "" {
		return "id:" + f.ID
	}
	return fmt.Sprintf("%s|%s|%s|%s|%.9f", f.RuleID, f.Actor, f.DedupKey, f.Detail, findingTS(f))
}

func findingTS(f model.Finding) float64 {
	if f.TS != 0 {
		return f.TS
	}
	if f.LastTS != 0 {
		return f.LastTS
	}
	return f.FirstTS
}

// Catalog returns the public chain template catalog used by /api/rules.
func (c *Correlator) Catalog() []map[string]any {
	out := make([]map[string]any, 0, len(chainTemplates))
	for _, template := range chainTemplates {
		stages := make([]string, 0, len(template.Stages))
		for _, stage := range template.Stages {
			stages = append(stages, stage.Name)
		}
		out = append(out, map[string]any{
			"id": template.ID, "title": template.Title, "severity": template.Severity,
			"stages": stages, "advice": template.Advice,
		})
	}
	return out
}

func incidentID() string {
	var b [5]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}
