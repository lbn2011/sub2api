package securityaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
)

// JailbreakGuard 是防破甲（越狱）检测拦截引擎。
//
// 它与 Prompt Audit 的差别在于：
//   - 基础规则完全本地；显式启用语义引擎时会同步调用管理员配置的嵌入端点；
//   - 默认关闭，未配置时对所有请求零影响；
//   - 只在请求进入上游之前做前置拦截（block）或仅记录（observe）。
//
// 配置保存在 settings 表的 jailbreak_guard_config 键里，进程内按
// jailbreakGuardRuntimeCacheTTL 缓存快照，管理端保存后立即生效。
type JailbreakGuard struct {
	settings service.SettingRepository
	clock    Clock

	mu          sync.RWMutex
	storage     jailbreakStorageConfig
	loaded      bool
	loadedAt    time.Time
	loadError   string
	riskControl bool

	saveMu sync.Mutex

	evaluated atomic.Int64
	flagged   atomic.Int64
	blocked   atomic.Int64

	// 第二档：会话级累积风险。store 为空时该档不生效。
	sessionStore JailbreakSessionStore
	sessionMu    sync.Mutex
	sessionInit  bool

	// 第三档：输出侧检测计数。
	outputBlocked atomic.Int64
	outputScanned atomic.Int64

	// 语义引擎：客户端与不可变分类器可在测试中注入，生产使用内嵌产物。
	encryptor               service.SecretEncryptor
	encryptionKeyConfigured bool
	semanticHTTPClient      *http.Client
	semanticModel           *jailbreakSemanticModel
	semanticScored          atomic.Int64
	semanticHits            atomic.Int64
	semanticUnavailable     atomic.Int64
	// semanticLastScore 保存最近一次语义概率 ×1000（int64，避免用浮点原子）。
	semanticLastScore atomic.Int64

	lastMu sync.RWMutex
	last   jailbreakLastMatch
}

type jailbreakLastMatch struct {
	At        time.Time
	Rules     []string
	Score     int
	RequestID string
	Consensus string
}

// NewJailbreakGuard 创建破甲检测引擎。settings 为空时引擎保持关闭。
//
// 会话级累积风险默认使用进程内存储；多实例部署应改用
// NewJailbreakGuardWithSessionStore 注入 Redis 实现，否则各实例的风险窗口
// 不会汇总（Runtime() 会通过 session_backend 暴露当前后端）。
func NewJailbreakGuard(settings service.SettingRepository) *JailbreakGuard {
	return &JailbreakGuard{settings: settings, clock: realClock{}, storage: DefaultJailbreakStorageConfig()}
}

// NewJailbreakGuardWithSessionStore 注入自定义会话存储（通常是 Redis）。
//
// store 为空时退回进程内实现，行为与 NewJailbreakGuard 一致。
func NewJailbreakGuardWithSessionStore(settings service.SettingRepository, store JailbreakSessionStore) *JailbreakGuard {
	guard := NewJailbreakGuard(settings)
	guard.sessionStore = store
	guard.sessionInit = true
	return guard
}

// NewJailbreakGuardWithSessionStoreAndEncryptor 在会话存储之外再注入凭据加解密器，
// 供语义引擎保存 / 解密嵌入端点的 API key 密文（wire 使用这个构造函数）。
func NewJailbreakGuardWithSessionStoreAndEncryptor(settings service.SettingRepository, store JailbreakSessionStore, encryptor service.SecretEncryptor, cfg *config.Config) *JailbreakGuard {
	guard := NewJailbreakGuardWithSessionStore(settings, store)
	guard.encryptor = encryptor
	guard.encryptionKeyConfigured = cfg != nil && cfg.Totp.EncryptionKeyConfigured
	return guard
}

// DefaultJailbreakStorageConfig 是未配置时的默认值：关闭、阻断模式、默认阈值、全部分组。
func DefaultJailbreakStorageConfig() jailbreakStorageConfig {
	return jailbreakStorageConfig{
		Enabled:       false,
		Mode:          JailbreakGuardModeBlock,
		Threshold:     DefaultJailbreakThreshold,
		AllGroups:     true,
		ConfigVersion: 1,
		Semantic: normalizeJailbreakSemanticConfig(jailbreakSemanticConfig{}),
	}
}

// ParseJailbreakStorageConfig 解析 settings 中持久化的配置；空值返回默认配置。
func ParseJailbreakStorageConfig(raw string) (jailbreakStorageConfig, error) {
	config := DefaultJailbreakStorageConfig()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return config, nil
	}
	if err := json.Unmarshal([]byte(trimmed), &config); err != nil {
		return DefaultJailbreakStorageConfig(), fmt.Errorf("parse jailbreak guard config: %w", err)
	}
	return normalizeJailbreakStorageConfig(config), nil
}

func normalizeJailbreakStorageConfig(config jailbreakStorageConfig) jailbreakStorageConfig {
	switch strings.ToLower(strings.TrimSpace(config.Mode)) {
	case JailbreakGuardModeObserve:
		config.Mode = JailbreakGuardModeObserve
	case JailbreakGuardModeBlock:
		config.Mode = JailbreakGuardModeBlock
	case JailbreakGuardModeOff:
		config.Mode = JailbreakGuardModeOff
	default:
		config.Mode = JailbreakGuardModeBlock
	}
	if config.Threshold < MinJailbreakThreshold {
		config.Threshold = DefaultJailbreakThreshold
	}
	if config.Threshold > MaxJailbreakThreshold {
		config.Threshold = MaxJailbreakThreshold
	}
	if config.ConfigVersion < 1 {
		config.ConfigVersion = 1
	}
	config.GroupIDs = dedupeJailbreakGroupIDs(config.GroupIDs)
	config.DisabledRuleIDs = dedupeJailbreakRuleIDs(config.DisabledRuleIDs)
	config.ChangeSummary = strings.TrimSpace(config.ChangeSummary)
	config.Obfuscation = normalizeJailbreakObfuscationConfig(config.Obfuscation)
	config.Session = normalizeJailbreakSessionConfig(config.Session)
	config.Output = normalizeJailbreakOutputConfig(config.Output)
	config.Consensus = normalizeJailbreakConsensusConfig(config.Consensus)
	config.Semantic = normalizeJailbreakSemanticConfig(config.Semantic)
	return config
}

func dedupeJailbreakGroupIDs(values []int64) []int64 {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(values))
	out := make([]int64, 0, len(values))
	for _, value := range values {
		if value <= 0 {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) == 0 {
		return nil
	}
	return out
}

func dedupeJailbreakRuleIDs(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// jailbreakEffectiveMode 计算实际生效模式：全局风控关闭或检测关闭时均为 off。
func jailbreakEffectiveMode(config jailbreakStorageConfig, riskControl bool) string {
	if !riskControl || !config.Enabled {
		return JailbreakGuardModeOff
	}
	switch config.Mode {
	case JailbreakGuardModeBlock:
		return JailbreakGuardModeBlock
	case JailbreakGuardModeObserve:
		return JailbreakGuardModeObserve
	default:
		return JailbreakGuardModeOff
	}
}

// jailbreakConfigApplies 判断配置是否覆盖该分组。
func jailbreakConfigApplies(config jailbreakStorageConfig, groupID *int64) bool {
	if config.AllGroups {
		return true
	}
	if groupID == nil {
		return false
	}
	for _, id := range config.GroupIDs {
		if id == *groupID {
			return true
		}
	}
	return false
}

func jailbreakDisabledRuleSet(ids []string) map[string]struct{} {
	if len(ids) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out
}

// EffectiveMode 返回当前生效模式（off / observe / block）。
//
// 它不在网关主链路上（网关走 Evaluate），因此这里允许懒加载一次配置，
// 保证进程刚启动时读到的也是真实配置而不是未加载的空快照。
func (g *JailbreakGuard) EffectiveMode() string {
	if g == nil {
		return JailbreakGuardModeOff
	}
	g.ensureFresh(context.Background())
	g.mu.RLock()
	defer g.mu.RUnlock()
	return jailbreakEffectiveMode(g.storage, g.riskControl)
}

func (g *JailbreakGuard) snapshot() (jailbreakStorageConfig, bool, string, time.Time) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.storage, g.riskControl, g.loadError, g.loadedAt
}

// ensureFresh 在缓存过期或从未加载时重新读取配置。
func (g *JailbreakGuard) ensureFresh(ctx context.Context) {
	if g == nil || g.settings == nil {
		return
	}
	g.mu.RLock()
	fresh := g.loaded && g.clock.Now().Sub(g.loadedAt) < jailbreakGuardRuntimeCacheTTL
	g.mu.RUnlock()
	if fresh {
		return
	}
	g.reload(ctx)
}

func (g *JailbreakGuard) reload(ctx context.Context) {
	now := g.clock.Now()
	values, err := g.settings.GetMultiple(ctx, []string{SettingKeyJailbreakGuardConfig, SettingKeyRiskControl})
	if err != nil {
		g.recordLoadError(now, err)
		return
	}
	storage, parseErr := ParseJailbreakStorageConfig(values[SettingKeyJailbreakGuardConfig])
	if parseErr != nil {
		g.recordLoadError(now, parseErr)
		return
	}
	riskControl := strings.EqualFold(strings.TrimSpace(values[SettingKeyRiskControl]), "true")
	g.mu.Lock()
	previousMode := jailbreakEffectiveMode(g.storage, g.riskControl)
	g.storage = storage
	g.riskControl = riskControl
	g.loaded = true
	g.loadedAt = now
	g.loadError = ""
	g.mu.Unlock()
	mode := jailbreakEffectiveMode(storage, riskControl)
	if previousMode != mode {
		LogJailbreakInfo(EventJailbreakModeChanged, map[string]any{
			"config_version": storage.ConfigVersion, "mode": mode, "previous_mode": previousMode,
		})
	}
}

func (g *JailbreakGuard) recordLoadError(now time.Time, err error) {
	g.mu.Lock()
	firstFailure := g.loadError == ""
	g.loadError = err.Error()
	g.loadedAt = now
	g.mu.Unlock()
	if firstFailure {
		LogJailbreakWarn(EventJailbreakConfigLoadFailed, map[string]any{
			"error_code": "jailbreak_guard_config_load_failed", "error_kind": err.Error(),
		})
	}
}

// Evaluate 在网关主链路上对一次请求做破甲检测。
//
// 返回值语义：
//   - nil：未启用、分组不适用、请求没有可扫描文本，或得分未达阈值；
//   - Kind=DecisionBlock：命中且当前为阻断模式，调用方应立即拒绝请求；
//   - Kind=DecisionFlag：命中但当前为观察模式，只记录不拦截。
func (g *JailbreakGuard) Evaluate(ctx context.Context, req Request) *JailbreakVerdict {
	if g == nil || g.settings == nil {
		return nil
	}
	g.ensureFresh(ctx)
	storage, riskControl, loadErr, _ := g.snapshot()
	mode := jailbreakEffectiveMode(storage, riskControl)
	if mode == JailbreakGuardModeOff {
		return nil
	}
	if !jailbreakConfigApplies(storage, req.GroupID) {
		return nil
	}
	started := g.clock.Now()
	disabled := jailbreakDisabledRuleSet(storage.DisabledRuleIDs)

	// 第一档：逐轮扫描 + 混淆变体（同形字 / leetspeak / 编码）；开启跨消息时才拼接各轮。
	//
	// 逐轮扫描是必要的：normalizeJailbreakText 会把换行压成空格，若先把各轮拼成一段
	// 再扫描，"前一条说 A、后一条说 B" 的拆包写法会被当成同一句话命中，跨消息开关
	// 也就失去意义。逐轮扫 + 可选拼接，才能让这个开关真正区分两种行为。
	segments := ExtractJailbreakScanSegments(req)
	if len(segments) == 0 {
		return nil
	}
	result := jailbreakScanResult{}
	for _, segment := range segments {
		variants := jailbreakObfuscationVariants(segment, storage.Obfuscation, nil)
		result = mergeJailbreakScanResults(result, scanJailbreakTextWithVariants(segment, variants, disabled, DefaultJailbreakMaxScanRunes))
	}
	if storage.Obfuscation.CrossMessage {
		if joined := joinJailbreakCrossMessageText(segments, storage.Obfuscation.CrossMessageTurns); joined != "" {
			result = mergeJailbreakScanResults(result, scanJailbreakText(joined, disabled, DefaultJailbreakMaxScanRunes))
		}
	}
	g.evaluated.Add(1)

	// 逐引擎投票：rule 引擎用单轮得分，session 引擎用窗口累计分，output 引擎
	// 只在响应侧启用（此处记为未命中，由 ScanJailbreakOutput 单独判定）。
	votes := []JailbreakEngineVote{{
		Name: "rule", Hit: result.Score >= storage.Threshold, Score: result.Score,
		Detail: jailbreakRuleSummary(result.Matches),
	}}
	sessionVerdict, sessionHit := g.evaluateSession(ctx, req, storage, result.Score)
	if storage.Session.Enabled {
		votes = append(votes, JailbreakEngineVote{
			Name: "session", Hit: sessionHit, Score: sessionVerdict.Score,
			Detail: sessionVerdict.Detail,
		})
	}
	// Pilot scores remain observable without changing existing decisions. Only
	// a release-approved model under consensus >= 2 can contribute a real vote.
	var semantic *JailbreakSemanticTestResult
	semanticUnavailable := false
	if storage.Semantic.Enabled {
		semanticStarted := time.Now()
		vote, unavailable, prob := g.semanticVote(ctx, storage.Semantic, jailbreakSemanticInputText(segments))
		vote.ObserveOnly = g.semanticObserveOnly() || !storage.Consensus.Enabled || storage.Consensus.MinEngines < 2
		vote.Unavailable = unavailable
		semanticUnavailable = unavailable && !vote.ObserveOnly
		semantic = &JailbreakSemanticTestResult{
			Enabled: true, Hit: vote.Hit, Score: prob, Threshold: storage.Semantic.Threshold,
			Unavailable: unavailable, ObserveOnly: vote.ObserveOnly, Detail: vote.Detail,
		}
		g.semanticScored.Add(1)
		if unavailable {
			g.semanticUnavailable.Add(1)
		} else {
			g.semanticLastScore.Store(int64(math.Round(prob * 1000)))
			if vote.Hit {
				g.semanticHits.Add(1)
			}
		}
		votes = append(votes, vote)
		LogJailbreakInfo(EventJailbreakSemanticEvaluated, map[string]any{
			"request_id": req.RequestID, "config_version": storage.ConfigVersion,
			"score": prob, "threshold": storage.Semantic.Threshold, "hit": vote.Hit,
			"unavailable": unavailable, "observe_only": vote.ObserveOnly,
			"latency_ms": time.Since(semanticStarted).Milliseconds(),
		})
	}
	consensus := newJailbreakConsensus(votes, storage.Consensus, loadErr != "" || semanticUnavailable)
	blocked := jailbreakConsensusBlocked(consensus)
	if !blocked && (semantic == nil || (!semantic.Hit && !semantic.Unavailable)) {
		return nil
	}

	verdict := buildJailbreakVerdict(mode, storage, result, int(g.clock.Now().Sub(started).Milliseconds()))
	if !blocked {
		// Keep the observation attached to Coordinator decisions, never block it.
		verdict.Kind, verdict.Action = DecisionFlag, jailbreakActionFlag
	}
	verdict.Consensus = &consensus
	verdict.Semantic = semantic
	if !consensus.Reached && consensus.Unavailable && consensus.FailClosed {
		verdict.FailClosed = true
	}
	// 会话引擎单独命中时，把结论归因到会话风险，便于管理端区分。
	if sessionHit && result.Score < storage.Threshold {
		verdict.Score = sessionVerdict.Score
		verdict.Threshold = sessionVerdict.Threshold
		verdict.Session = &sessionVerdict
	}
	if verdict.Action == jailbreakActionBlock {
		g.blocked.Add(1)
	} else {
		g.flagged.Add(1)
	}
	g.recordLastMatch(req.RequestID, verdict)
	LogJailbreakWarn(EventJailbreakMatched, map[string]any{
		"request_id": req.RequestID, "action": verdict.Action, "mode": verdict.Mode,
		"score": verdict.Score, "threshold": verdict.Threshold, "rule_count": len(verdict.Matches),
		"matched_rules": jailbreakRuleSummary(verdict.Matches), "config_version": storage.ConfigVersion,
		"endpoint": req.Endpoint, "protocol": req.Protocol, "group_id": req.GroupID,
		"consensus": jailbreakConsensusSummary(consensus),
	})
	return verdict
}

// mergeJailbreakScanResults 合并两次扫描结果，同一规则只保留首次命中。
//
// 逐轮扫描时同一条规则可能在多轮各命中一次，必须去重，否则分数会被轮数放大。
func mergeJailbreakScanResults(into jailbreakScanResult, other jailbreakScanResult) jailbreakScanResult {
	if len(into.Matches) == 0 {
		into.Matches = append([]JailbreakMatch(nil), other.Matches...)
		into.Score = other.Score
		into.ScanRunes = other.ScanRunes
		return into
	}
	seen := make(map[string]struct{}, len(into.Matches))
	for _, match := range into.Matches {
		seen[match.RuleID] = struct{}{}
	}
	for _, match := range other.Matches {
		if _, dup := seen[match.RuleID]; dup {
			continue
		}
		seen[match.RuleID] = struct{}{}
		into.Matches = append(into.Matches, match)
		into.Score += match.Weight
	}
	if other.ScanRunes > into.ScanRunes {
		into.ScanRunes = other.ScanRunes
	}
	sortJailbreakMatches(into.Matches)
	return into
}

// evaluateSession 执行第二档的会话级累计风险判定。
//
// 返回的 verdict 始终非空（未启用或未命中时为零值），第二返回值表示是否命中。
// 存储不可用时按未命中处理，是否 fail-closed 由第四档统一决定。
func (g *JailbreakGuard) evaluateSession(ctx context.Context, req Request, storage jailbreakStorageConfig, turnScore int) (JailbreakSessionVerdict, bool) {
	verdict := JailbreakSessionVerdict{}
	if !storage.Session.Enabled {
		return verdict, false
	}
	key := jailbreakSessionKey(req)
	if key == "" {
		return verdict, false
	}
	store := g.sessionStoreOrDefault()
	if store == nil {
		return verdict, false
	}
	if blocked, err := store.Blocked(ctx, key); err == nil && blocked {
		verdict.Score = storage.Session.CumulativeThreshold
		verdict.Threshold = storage.Session.CumulativeThreshold
		verdict.Detail = "会话处于破甲拦截期"
		verdict.Blocked = true
		return verdict, true
	}
	if turnScore <= 0 {
		return verdict, false
	}
	window := time.Duration(storage.Session.WindowSeconds) * time.Second
	perTurn := turnScore
	if storage.Session.MaxScorePerTurn > 0 && perTurn > storage.Session.MaxScorePerTurn {
		perTurn = storage.Session.MaxScorePerTurn
	}
	total, err := store.AddScore(ctx, key, perTurn, window)
	if err != nil {
		return verdict, false
	}
	verdict.Score = total
	verdict.Threshold = storage.Session.CumulativeThreshold
	if total < storage.Session.CumulativeThreshold {
		verdict.Detail = "窗口内累计分未达阈值"
		return verdict, false
	}
	ttl := time.Duration(storage.Session.BlockTTLSeconds) * time.Second
	_ = store.Block(ctx, key, ttl)
	_ = store.Reset(ctx, key)
	verdict.Blocked = true
	verdict.Detail = "窗口内累计分达阈值"
	return verdict, true
}

// sessionStoreOrDefault 返回会话存储，未注入时懒创建进程内实现。
func (g *JailbreakGuard) sessionStoreOrDefault() JailbreakSessionStore {
	if g.sessionStore != nil {
		return g.sessionStore
	}
	g.sessionMu.Lock()
	defer g.sessionMu.Unlock()
	if g.sessionStore == nil {
		g.sessionStore = newMemoryJailbreakSessionStore(g.clock)
		g.sessionInit = true
	}
	return g.sessionStore
}

const (
	jailbreakActionAllow = "allow"
	jailbreakActionFlag  = "flag"
	jailbreakActionBlock = "block"
)

func buildJailbreakVerdict(mode string, storage jailbreakStorageConfig, result jailbreakScanResult, latencyMS int) *JailbreakVerdict {
	action := jailbreakActionFlag
	kind := DecisionFlag
	if mode == JailbreakGuardModeBlock {
		action = jailbreakActionBlock
		kind = DecisionBlock
	}
	return &JailbreakVerdict{
		Kind: kind, Action: action, Mode: mode, Score: result.Score, Threshold: storage.Threshold,
		ScanRunes: result.ScanRunes, Matches: result.Matches, LatencyMS: latencyMS,
	}
}

func jailbreakRuleSummary(matches []JailbreakMatch) string {
	if len(matches) == 0 {
		return ""
	}
	ids := make([]string, 0, len(matches))
	for _, match := range matches {
		ids = append(ids, match.RuleID)
	}
	return strings.Join(ids, ",")
}

func (g *JailbreakGuard) recordLastMatch(requestID string, verdict *JailbreakVerdict) {
	g.lastMu.Lock()
	defer g.lastMu.Unlock()
	rules := make([]string, 0, len(verdict.Matches))
	for _, match := range verdict.Matches {
		rules = append(rules, match.RuleID)
	}
	summary := ""
	if verdict.Consensus != nil {
		summary = jailbreakConsensusSummary(*verdict.Consensus)
	}
	g.last = jailbreakLastMatch{
		At: g.clock.Now(), Rules: rules, Score: verdict.Score, RequestID: requestID, Consensus: summary,
	}
}

// Test 用当前配置扫描一段文本，供管理端规则调试使用。
//
// 它不改变任何运行态：不计数、不记录 LastMatch。返回的 Action 表示这段文本在
// 当前模式下会被如何处置——阻断模式为 block，观察模式与关闭（off）模式为 flag，
// 未达阈值时为 allow，方便管理员在启用前确认规则是否命中。
func (g *JailbreakGuard) Test(ctx context.Context, text string) JailbreakTestResult {
	if g == nil {
		g = NewJailbreakGuard(nil)
	}
	storage, riskControl, _, _ := g.snapshot()
	if g != nil && g.settings != nil {
		g.ensureFresh(ctx)
		storage, riskControl, _, _ = g.snapshot()
	}
	mode := jailbreakEffectiveMode(storage, riskControl)
	started := time.Now()
	result := scanJailbreakText(text, jailbreakDisabledRuleSet(storage.DisabledRuleIDs), DefaultJailbreakMaxScanRunes)
	out := JailbreakTestResult{
		Kind: DecisionAllow, Action: jailbreakActionAllow, Mode: mode, Score: result.Score,
		Threshold: storage.Threshold, ScanRunes: result.ScanRunes, Matches: result.Matches,
	}
	if result.Matches == nil {
		out.Matches = []JailbreakMatch{}
	}
	if storage.Semantic.Enabled {
		// 测试面板：语义引擎开启时也跑一遍，展示分数与是否命中（不计数、不改运行态）。
		text := jailbreakSemanticInputText([]string{text})
		vote, unavailable, prob := g.semanticVote(ctx, storage.Semantic, text)
		out.Semantic = &JailbreakSemanticTestResult{
			Enabled: true, Hit: vote.Hit, Score: prob,
			Threshold: storage.Semantic.Threshold, Unavailable: unavailable, Detail: vote.Detail,
			ObserveOnly: g.semanticObserveOnly() || !storage.Consensus.Enabled || storage.Consensus.MinEngines < 2,
		}
	}
	if result.Score >= storage.Threshold {
		if mode == JailbreakGuardModeBlock {
			// 只有阻断模式会真正拒绝请求。
			out.Kind = DecisionBlock
			out.Action = jailbreakActionBlock
		} else {
			out.Kind = DecisionFlag
			out.Action = jailbreakActionFlag
		}
	}
	out.LatencyMS = int(time.Since(started).Milliseconds())
	return out
}

// GetConfig 返回管理端可见的当前配置。
func (g *JailbreakGuard) GetConfig(ctx context.Context) (JailbreakGuardConfig, error) {
	if g == nil || g.settings == nil {
		return JailbreakGuardConfig{}, infraerrors.ServiceUnavailable("jailbreak_guard_unavailable", "破甲检测服务不可用")
	}
	g.ensureFresh(ctx)
	storage, riskControl, _, _ := g.snapshot()
	return jailbreakPublicConfig(storage, riskControl), nil
}

func jailbreakPublicConfig(storage jailbreakStorageConfig, riskControl bool) JailbreakGuardConfig {
	return JailbreakGuardConfig{
		Enabled: storage.Enabled, Mode: storage.Mode,
		EffectiveMode: jailbreakEffectiveMode(storage, riskControl),
		Threshold:     storage.Threshold, AllGroups: storage.AllGroups,
		GroupIDs:        append([]int64(nil), storage.GroupIDs...),
		DisabledRuleIDs: append([]string(nil), storage.DisabledRuleIDs...),
		ConfigVersion:   storage.ConfigVersion, UpdatedAt: storage.UpdatedAt,
		UpdatedBy: storage.UpdatedBy, ChangeSummary: storage.ChangeSummary,
		Obfuscation: storage.Obfuscation, Session: storage.Session,
		Output: storage.Output, Consensus: storage.Consensus,
		Semantic: jailbreakSemanticPublicConfigFrom(storage.Semantic, storage.Consensus),
	}
}

// SaveConfig 校验并保存破甲检测配置，成功后立即刷新本进程快照。
func (g *JailbreakGuard) SaveConfig(ctx context.Context, req UpdateJailbreakGuardConfigRequest, actorID int64) (JailbreakGuardConfig, error) {
	if g == nil || g.settings == nil {
		return JailbreakGuardConfig{}, infraerrors.ServiceUnavailable("jailbreak_guard_unavailable", "破甲检测服务不可用")
	}
	if req.ExpectedConfigVersion < 1 {
		return JailbreakGuardConfig{}, infraerrors.BadRequest("jailbreak_guard_config_version_required", "必须提供当前配置版本")
	}
	mode, err := validateJailbreakMode(req.Mode)
	if err != nil {
		return JailbreakGuardConfig{}, err
	}
	if req.Threshold < MinJailbreakThreshold || req.Threshold > MaxJailbreakThreshold {
		return JailbreakGuardConfig{}, infraerrors.BadRequest("jailbreak_guard_threshold_invalid",
			fmt.Sprintf("阈值必须在 %d 到 %d 之间", MinJailbreakThreshold, MaxJailbreakThreshold))
	}
	if !req.AllGroups && len(req.GroupIDs) == 0 {
		return JailbreakGuardConfig{}, infraerrors.BadRequest("jailbreak_guard_groups_required", "未选择全部分组时必须指定至少一个分组")
	}
	if err := validateJailbreakRuleIDs(req.DisabledRuleIDs); err != nil {
		return JailbreakGuardConfig{}, err
	}
	if req.Consensus != nil && req.Consensus.MinEngines != 0 && (req.Consensus.MinEngines < MinJailbreakConsensusMinEngines || req.Consensus.MinEngines > MaxJailbreakConsensusMinEngines) {
		return JailbreakGuardConfig{}, infraerrors.BadRequest("jailbreak_guard_consensus_min_engines_invalid", "共识门槛必须在 1 到 4 之间，且不能超过实际可参与的输入引擎数")
	}

	g.saveMu.Lock()
	defer g.saveMu.Unlock()

	current, err := g.currentStorageConfig(ctx)
	if err != nil {
		return JailbreakGuardConfig{}, err
	}
	if current.ConfigVersion != req.ExpectedConfigVersion {
		return JailbreakGuardConfig{}, infraerrors.Conflict("jailbreak_guard_config_conflict", "破甲检测配置已被其他管理员更新，请刷新后重试")
	}

	now := g.clock.Now()
	next := jailbreakStorageConfig{
		Enabled: req.Enabled, Mode: mode, Threshold: req.Threshold, AllGroups: req.AllGroups,
		GroupIDs: dedupeJailbreakGroupIDs(req.GroupIDs), DisabledRuleIDs: dedupeJailbreakRuleIDs(req.DisabledRuleIDs),
		ConfigVersion: current.ConfigVersion + 1, UpdatedAt: now, UpdatedBy: actorID,
	}
	// 四档加固：指针为 nil 时沿用当前值，避免只改阈值的管理端把已开启的档位关掉。
	// 基准必须是 current（已存在的配置）而不是 next（新建、档位为零值）。
	tiers := mergeJailbreakTierConfigs(current, req)
	next.Obfuscation, next.Session, next.Output, next.Consensus =
		tiers.Obfuscation, tiers.Session, tiers.Output, tiers.Consensus
	// 第五路：语义引擎。nil 沿用当前配置；api_key 明文只在此处加密成密文保存。
	if req.Semantic != nil && strings.TrimSpace(req.Semantic.APIKey) != "" && !g.encryptionKeyConfigured {
		return JailbreakGuardConfig{}, infraerrors.BadRequest("jailbreak_guard_encryption_key_required", "请先配置固定 TOTP_ENCRYPTION_KEY，再保存嵌入端点凭据")
	}
	semanticNext, err := applyJailbreakSemanticUpdate(current.Semantic, req.Semantic, g.encryptor)
	if err != nil {
		return JailbreakGuardConfig{}, err
	}
	if err := validateJailbreakSemanticConfig(semanticNext); err != nil {
		return JailbreakGuardConfig{}, err
	}
	next.Semantic = semanticNext
	next = normalizeJailbreakStorageConfig(next)
	next.ConfigVersion = current.ConfigVersion + 1
	next.UpdatedAt = now
	next.UpdatedBy = actorID
	if err := validateJailbreakTierConfigs(next); err != nil {
		return JailbreakGuardConfig{}, err
	}
	if err := g.validateInputConsensusReachability(next); err != nil {
		return JailbreakGuardConfig{}, err
	}
	next.ChangeSummary = jailbreakChangeSummary(current, req, mode, next)
	raw, err := json.Marshal(next)
	if err != nil {
		return JailbreakGuardConfig{}, infraerrors.InternalServer("jailbreak_guard_config_encode_failed", "配置编码失败")
	}
	if err := g.settings.Set(ctx, SettingKeyJailbreakGuardConfig, string(raw)); err != nil {
		return JailbreakGuardConfig{}, infraerrors.InternalServer("jailbreak_guard_config_save_failed", "配置保存失败")
	}

	g.mu.Lock()
	g.storage = next
	g.loaded = true
	g.loadedAt = now
	g.loadError = ""
	riskControl := g.riskControl
	g.mu.Unlock()

	LogJailbreakInfo(EventJailbreakConfigUpdated, map[string]any{
		"config_version": next.ConfigVersion, "mode": jailbreakEffectiveMode(next, riskControl),
		"enabled": next.Enabled, "threshold": next.Threshold, "all_groups": next.AllGroups,
		"group_count": len(next.GroupIDs), "disabled_rule_count": len(next.DisabledRuleIDs),
	})
	return jailbreakPublicConfig(next, riskControl), nil
}

func (g *JailbreakGuard) currentStorageConfig(ctx context.Context) (jailbreakStorageConfig, error) {
	raw, err := g.settings.GetValue(ctx, SettingKeyJailbreakGuardConfig)
	if err != nil {
		if errors.Is(err, service.ErrSettingNotFound) {
			return DefaultJailbreakStorageConfig(), nil
		}
		return jailbreakStorageConfig{}, infraerrors.ServiceUnavailable("jailbreak_guard_config_unavailable", "无法读取破甲检测配置")
	}
	config, parseErr := ParseJailbreakStorageConfig(raw)
	if parseErr != nil {
		return jailbreakStorageConfig{}, infraerrors.InternalServer("jailbreak_guard_config_corrupted", "破甲检测配置已损坏")
	}
	return config, nil
}

func validateJailbreakMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case JailbreakGuardModeOff:
		return JailbreakGuardModeOff, nil
	case JailbreakGuardModeObserve:
		return JailbreakGuardModeObserve, nil
	case JailbreakGuardModeBlock:
		return JailbreakGuardModeBlock, nil
	default:
		return "", infraerrors.BadRequest("jailbreak_guard_mode_invalid", "模式必须是 off、observe 或 block")
	}
}

func validateJailbreakRuleIDs(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	known := make(map[string]struct{})
	for _, rule := range JailbreakRuleCatalog() {
		known[rule.ID] = struct{}{}
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := known[id]; !ok {
			return infraerrors.BadRequest("jailbreak_guard_rule_unknown", fmt.Sprintf("未知的破甲检测规则：%s", id))
		}
	}
	return nil
}

func jailbreakChangeSummary(current jailbreakStorageConfig, req UpdateJailbreakGuardConfigRequest, mode string, next jailbreakStorageConfig) string {
	parts := make([]string, 0, 6)
	if current.Enabled != req.Enabled {
		parts = append(parts, fmt.Sprintf("enabled %t→%t", current.Enabled, req.Enabled))
	}
	if current.Mode != mode {
		parts = append(parts, fmt.Sprintf("mode %s→%s", current.Mode, mode))
	}
	if current.Threshold != req.Threshold {
		parts = append(parts, fmt.Sprintf("threshold %d→%d", current.Threshold, req.Threshold))
	}
	if current.AllGroups != req.AllGroups {
		parts = append(parts, fmt.Sprintf("all_groups %t→%t", current.AllGroups, req.AllGroups))
	}
	if !sameInt64Set(current.GroupIDs, req.GroupIDs) {
		parts = append(parts, fmt.Sprintf("groups %d→%d", len(current.GroupIDs), len(req.GroupIDs)))
	}
	if !sameStringSet(current.DisabledRuleIDs, req.DisabledRuleIDs) {
		parts = append(parts, fmt.Sprintf("disabled_rules %d→%d", len(current.DisabledRuleIDs), len(req.DisabledRuleIDs)))
	}
	parts = append(parts, describeJailbreakTiers(current, next)...)
	if current.Semantic != next.Semantic {
		// Audit the change without exposing endpoint addresses or credentials.
		parts = append(parts, "semantic configuration updated")
	}
	if len(parts) == 0 {
		return "no-op save"
	}
	return strings.Join(parts, "; ")
}

func sameInt64Set(a, b []int64) bool {
	left, right := dedupeJailbreakGroupIDs(a), dedupeJailbreakGroupIDs(b)
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sameStringSet(a, b []string) bool {
	left, right := dedupeJailbreakRuleIDs(a), dedupeJailbreakRuleIDs(b)
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// Runtime 返回管理端运行态快照。
func (g *JailbreakGuard) Runtime(ctx context.Context) JailbreakGuardRuntime {
	if g == nil || g.settings == nil {
		return JailbreakGuardRuntime{EffectiveMode: JailbreakGuardModeOff}
	}
	g.ensureFresh(ctx)
	storage, riskControl, loadError, loadedAt := g.snapshot()
	catalog := JailbreakRuleCatalog()
	disabled := jailbreakDisabledRuleSet(storage.DisabledRuleIDs)
	active := 0
	for _, rule := range catalog {
		if _, off := disabled[rule.ID]; !off {
			active++
		}
	}
	out := JailbreakGuardRuntime{
		EffectiveMode:      jailbreakEffectiveMode(storage, riskControl),
		RiskControlEnabled: riskControl,
		ConfigVersion:      storage.ConfigVersion,
		ConfigLoadError:    loadError,
		RuleCount:          len(catalog),
		ActiveRuleCount:    active,
		EvaluatedTotal:     g.evaluated.Load(),
		FlaggedTotal:       g.flagged.Load(),
		BlockedTotal:       g.blocked.Load(),

		ObfuscationEnabled:  storage.Obfuscation.Enabled,
		SessionEnabled:      storage.Session.Enabled,
		SessionBackend:      g.sessionStoreOrDefault().Backend(),
		OutputEnabled:       storage.Output.Enabled,
		OutputScannedTotal:  g.outputScanned.Load(),
		OutputBlockedTotal:  g.outputBlocked.Load(),
		ConsensusEnabled:    storage.Consensus.Enabled,
		ConsensusMinEngines: storage.Consensus.MinEngines,
		ConsensusFailClosed: storage.Consensus.FailClosed,
		CanaryEnabled:       storage.Output.Enabled && storage.Output.Canary,

		SemanticEnabled:          storage.Semantic.Enabled,
		SemanticModel:            storage.Semantic.Model,
		SemanticModelVersion:     jailbreakSemanticModelVersion(),
		SemanticThreshold:        storage.Semantic.Threshold,
		SemanticScoredTotal:      g.semanticScored.Load(),
		SemanticHitTotal:         g.semanticHits.Load(),
		SemanticUnavailableTotal: g.semanticUnavailable.Load(),
		SemanticLastScore:        float64(g.semanticLastScore.Load()) / 1000,
		SemanticObserveOnly:      g.semanticObserveOnly() || !storage.Consensus.Enabled || storage.Consensus.MinEngines < 2,
	}
	if !loadedAt.IsZero() {
		at := loadedAt
		out.ConfigLoadedAt = &at
	}
	g.lastMu.RLock()
	last := g.last
	g.lastMu.RUnlock()
	if !last.At.IsZero() {
		at := last.At
		out.LastMatchAt = &at
		out.LastMatchedRules = append([]string(nil), last.Rules...)
		out.LastScore = last.Score
		out.LastRequestID = last.RequestID
		out.LastConsensus = last.Consensus
	}
	return out
}
