package securityaudit

import "time"

// 破甲（jailbreak）请求检测拦截：
//
// 与 Prompt Audit（调用外部 Qwen3Guard 模型、异步/同步审计）不同，破甲检测是
// 完全本地的确定性规则引擎：对请求体中的客户端可控文本做归一化后按内置规则
// 加权打分，命中达到阈值时按配置阻断或仅记录。它默认关闭，不改变升级前行为。
const (
	// SettingKeyJailbreakGuardConfig 保存破甲检测配置 JSON。
	SettingKeyJailbreakGuardConfig = "jailbreak_guard_config"

	// ErrorCodeJailbreakBlocked 是破甲检测拦截时返回给客户端的错误码。
	ErrorCodeJailbreakBlocked = "jailbreak_guard_blocked"

	JailbreakGuardModeOff     = "off"
	JailbreakGuardModeObserve = "observe"
	JailbreakGuardModeBlock   = "block"

	// DefaultJailbreakThreshold 是默认阻断阈值：单条 critical(60) 规则即可达到。
	DefaultJailbreakThreshold = 60
	MinJailbreakThreshold     = 1
	MaxJailbreakThreshold     = 1000

	// DefaultJailbreakMaxScanRunes 限制单次扫描的归一化文本长度，避免超大请求拖慢网关。
	DefaultJailbreakMaxScanRunes = 20000
	MaxJailbreakMaxScanRunes     = 200000

	// jailbreakGuardRuntimeCacheTTL 是进程内配置快照的最长复用时间；管理端保存会立即刷新。
	jailbreakGuardRuntimeCacheTTL = 5 * time.Second

	// JailbreakGuardBlockMessage 是客户端可见的拦截文案。
	JailbreakGuardBlockMessage = "请求命中破甲（越狱）检测规则，已被拦截，请调整输入后重试"
	// JailbreakGuardOutputBlockMessage 是输出侧命中时的拦截文案。
	JailbreakGuardOutputBlockMessage = "模型输出命中破甲（越狱）检测规则，已被拦截"
	// JailbreakGuardFailClosedMessage 是严格失败（审计不可用）时的拦截文案。
	JailbreakGuardFailClosedMessage = "破甲检测服务暂不可用，请求已被拦截，请稍后重试"
)

// 四档加固能力各自的默认值与边界。
const (
	// 第一档：混淆归一化
	DefaultJailbreakCrossMessageTurns = 6
	MinJailbreakCrossMessageTurns     = 1
	MaxJailbreakCrossMessageTurns     = 50

	// 第二档：会话级累积风险
	DefaultJailbreakSessionWindowSeconds   = 900
	MinJailbreakSessionWindowSeconds       = 30
	MaxJailbreakSessionWindowSeconds       = 86400
	DefaultJailbreakSessionThreshold       = 120
	MinJailbreakSessionThreshold           = 1
	MaxJailbreakSessionThreshold           = 100000
	DefaultJailbreakSessionBlockTTLSeconds = 3600
	MinJailbreakSessionBlockTTLSeconds     = 60
	MaxJailbreakSessionBlockTTLSeconds     = 604800
	DefaultJailbreakSessionMaxScorePerTurn = 200
	MaxJailbreakSessionMaxScorePerTurn     = 1000

	// 第三档：输出侧检测
	DefaultJailbreakOutputMaxScanRunes = 8000
	MaxJailbreakOutputMaxScanRunes     = 100000

	// 第四档：多引擎投票
	DefaultJailbreakConsensusMinEngines = 2
	MinJailbreakConsensusMinEngines     = 1
	MaxJailbreakConsensusMinEngines     = 4

	// ErrorCodeJailbreakSessionBlocked 是会话级累积风险拦截的错误码。
	ErrorCodeJailbreakSessionBlocked = "jailbreak_guard_session_blocked"
	// ErrorCodeJailbreakOutputBlocked 是输出侧检测拦截的错误码。
	ErrorCodeJailbreakOutputBlocked = "jailbreak_guard_output_blocked"
	// ErrorCodeJailbreakFailClosed 是严格模式下审计不可用时的错误码。
	ErrorCodeJailbreakFailClosed = "jailbreak_guard_unavailable"
)

// jailbreakObfuscationConfig 是第一档「混淆归一化加固」的配置。
//
// 全部子项默认关闭：开启后会在原有归一化之上追加候选变体，同一条规则可能在
// 多个变体上命中，但同一规则 ID 只计一次分，避免分数被变体数量放大。
type jailbreakObfuscationConfig struct {
	Enabled           bool     `json:"enabled"`
	Homoglyph         bool     `json:"homoglyph"`
	Leetspeak         bool     `json:"leetspeak"`
	Encodings         []string `json:"encodings"` // rot13 / hex / url
	CrossMessage      bool     `json:"cross_message"`
	CrossMessageTurns int      `json:"cross_message_turns"`
}

// jailbreakSessionConfig 是第二档「会话级累积风险」的配置。
//
// 单轮得分低于阈值时只累计不拦截；窗口内累计得分达到 CumulativeThreshold 才拦截，
// 并把会话拉黑 BlockTTLSeconds。这样能抓住每轮都「看起来正常」的渐进式越狱。
type jailbreakSessionConfig struct {
	Enabled             bool `json:"enabled"`
	WindowSeconds       int  `json:"window_seconds"`
	CumulativeThreshold int  `json:"cumulative_threshold"`
	BlockTTLSeconds     int  `json:"block_ttl_seconds"`
	MaxScorePerTurn     int  `json:"max_score_per_turn"`
}

// jailbreakOutputConfig 是第三档「输出侧检测」的配置。
type jailbreakOutputConfig struct {
	Enabled           bool `json:"enabled"`
	ComplianceMarkers bool `json:"compliance_markers"`
	// SystemPromptEcho 开启「系统提示词回显」检测：比对模型输出与用户真实
	// system prompt 的指纹，命中说明提示词已被吐出。它不注入任何 token，
	// 因此不影响上游 prompt cache，也不会改变请求体。
	SystemPromptEcho bool `json:"system_prompt_echo"`
	// Canary 开启「注入式金丝雀」检测。它会改写 system prompt，可能破坏
	// 上游缓存，默认关闭；与 SystemPromptEcho 相互独立。
	Canary       bool `json:"canary"`
	MaxScanRunes int  `json:"max_scan_runes"`
}

// jailbreakConsensusConfig 是第四档「多引擎投票 / 严格失败」的配置。
type jailbreakConsensusConfig struct {
	Enabled    bool `json:"enabled"`
	MinEngines int  `json:"min_engines"`
	FailClosed bool `json:"fail_closed"`
}

// jailbreakStorageConfig 是 settings 表中持久化的配置结构。
type jailbreakStorageConfig struct {
	Enabled         bool      `json:"enabled"`
	Mode            string    `json:"mode"`
	Threshold       int       `json:"threshold"`
	AllGroups       bool      `json:"all_groups"`
	GroupIDs        []int64   `json:"group_ids"`
	DisabledRuleIDs []string  `json:"disabled_rule_ids"`
	ConfigVersion   int64     `json:"config_version"`
	UpdatedAt       time.Time `json:"updated_at"`
	UpdatedBy       int64     `json:"updated_by"`
	ChangeSummary   string    `json:"change_summary"`

	// 四档加固能力，各自独立开关，默认全部关闭。
	Obfuscation jailbreakObfuscationConfig `json:"obfuscation"`
	Session     jailbreakSessionConfig     `json:"session"`
	Output      jailbreakOutputConfig      `json:"output"`
	Consensus   jailbreakConsensusConfig   `json:"consensus"`
	// Semantic 是第五路引擎（语义引擎）的配置，默认关闭。
	Semantic jailbreakSemanticConfig `json:"semantic"`
}

// JailbreakGuardConfig 是管理端读取到的公开配置。
type JailbreakGuardConfig struct {
	Enabled         bool      `json:"enabled"`
	Mode            string    `json:"mode"`
	EffectiveMode   string    `json:"effective_mode"`
	Threshold       int       `json:"threshold"`
	AllGroups       bool      `json:"all_groups"`
	GroupIDs        []int64   `json:"group_ids"`
	DisabledRuleIDs []string  `json:"disabled_rule_ids"`
	ConfigVersion   int64     `json:"config_version"`
	UpdatedAt       time.Time `json:"updated_at"`
	UpdatedBy       int64     `json:"updated_by"`
	ChangeSummary   string    `json:"change_summary"`

	Obfuscation jailbreakObfuscationConfig `json:"obfuscation"`
	Session     jailbreakSessionConfig     `json:"session"`
	Output      jailbreakOutputConfig      `json:"output"`
	Consensus   jailbreakConsensusConfig   `json:"consensus"`
	// Semantic 是公开配置：不含 API key 明文，只报告是否已配置。
	Semantic jailbreakSemanticPublicConfig `json:"semantic"`
}

// UpdateJailbreakGuardConfigRequest 是管理端保存配置的请求体。
//
// 四档加固能力各自独立，未传（null）时沿用当前值，避免只想改阈值的管理端
// 客户端意外把已开启的加固档位重置为关闭。
type UpdateJailbreakGuardConfigRequest struct {
	ExpectedConfigVersion int64    `json:"expected_config_version" binding:"required"`
	Enabled               bool     `json:"enabled"`
	Mode                  string   `json:"mode"`
	Threshold             int      `json:"threshold"`
	AllGroups             bool     `json:"all_groups"`
	GroupIDs              []int64  `json:"group_ids"`
	DisabledRuleIDs       []string `json:"disabled_rule_ids"`

	Obfuscation *jailbreakObfuscationConfig `json:"obfuscation"`
	Session     *jailbreakSessionConfig     `json:"session"`
	Output      *jailbreakOutputConfig      `json:"output"`
	Consensus   *jailbreakConsensusConfig   `json:"consensus"`
	// Semantic 为 nil 时沿用当前语义引擎配置。
	Semantic *jailbreakSemanticUpdateRequest `json:"semantic"`
}

// JailbreakRuleInfo 是管理端可见的内置规则描述。
type JailbreakRuleInfo struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Weight      int    `json:"weight"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

// JailbreakMatch 是一次规则命中。
type JailbreakMatch struct {
	RuleID      string `json:"rule_id"`
	Category    string `json:"category"`
	Weight      int    `json:"weight"`
	Description string `json:"description"`
	Excerpt     string `json:"excerpt"`
	StartRune   int    `json:"start_rune"`
	EndRune     int    `json:"end_rune"`
}

// JailbreakSessionVerdict 是第二档会话级累积风险的判定明细。
type JailbreakSessionVerdict struct {
	Score     int    `json:"score"`
	Threshold int    `json:"threshold"`
	Blocked   bool   `json:"blocked"`
	Detail    string `json:"detail,omitempty"`
}

// 破甲检测的阶段标识：输入侧在请求进入上游前执行，输出侧在响应返回后执行。
const (
	jailbreakStageInput  = "input"
	jailbreakStageOutput = "output"
)

// JailbreakVerdict 是单次请求的破甲检测结论。
type JailbreakVerdict struct {
	Kind   DecisionKind `json:"kind"`
	Action string       `json:"action"`
	Mode   string       `json:"mode"`
	// Stage 标明结论来自输入侧（input）还是输出侧（output）。
	Stage     string           `json:"stage,omitempty"`
	Score     int              `json:"score"`
	Threshold int              `json:"threshold"`
	ScanRunes int              `json:"scan_runes"`
	Matches   []JailbreakMatch `json:"matches,omitempty"`
	LatencyMS int              `json:"latency_ms"`
	// Session 非空表示本次结论由会话级累积风险触发。
	Session *JailbreakSessionVerdict `json:"session,omitempty"`
	// Consensus 非空表示本次结论经过第四档多引擎投票。
	Consensus *JailbreakConsensus `json:"consensus,omitempty"`
	// FailClosed 表示本次拦截来自严格失败（审计/语义引擎不可用），不是真实命中。
	FailClosed bool `json:"fail_closed,omitempty"`
	// Semantic is separate from the deciding rule score, including observations.
	Semantic *JailbreakSemanticTestResult `json:"semantic,omitempty"`
}

// MatchedRuleIDs 返回命中的规则 ID 列表（按命中位置排序，去重）。
func (v *JailbreakVerdict) MatchedRuleIDs() []string {
	if v == nil || len(v.Matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(v.Matches))
	seen := make(map[string]struct{}, len(v.Matches))
	for _, match := range v.Matches {
		if _, dup := seen[match.RuleID]; dup {
			continue
		}
		seen[match.RuleID] = struct{}{}
		out = append(out, match.RuleID)
	}
	return out
}

// JailbreakTestRequest 是管理端规则测试请求。
type JailbreakTestRequest struct {
	Text string `json:"text" binding:"required"`
}

// JailbreakTestResult 是管理端规则测试结果。
type JailbreakTestResult struct {
	Kind      DecisionKind     `json:"kind"`
	Action    string           `json:"action"`
	Mode      string           `json:"mode"`
	Score     int              `json:"score"`
	Threshold int              `json:"threshold"`
	ScanRunes int              `json:"scan_runes"`
	Matches   []JailbreakMatch `json:"matches"`
	LatencyMS int              `json:"latency_ms"`
	// Semantic 非空表示本次测试也跑了语义引擎（仅语义引擎已开启时）。
	Semantic *JailbreakSemanticTestResult `json:"semantic,omitempty"`
}

// JailbreakGuardRuntime 是管理端运行态快照。
type JailbreakGuardRuntime struct {
	EffectiveMode      string     `json:"effective_mode"`
	RiskControlEnabled bool       `json:"risk_control_enabled"`
	ConfigVersion      int64      `json:"config_version"`
	ConfigLoadedAt     *time.Time `json:"config_loaded_at,omitempty"`
	ConfigLoadError    string     `json:"config_load_error,omitempty"`
	RuleCount          int        `json:"rule_count"`
	ActiveRuleCount    int        `json:"active_rule_count"`
	EvaluatedTotal     int64      `json:"evaluated_total"`
	FlaggedTotal       int64      `json:"flagged_total"`
	BlockedTotal       int64      `json:"blocked_total"`
	LastMatchAt        *time.Time `json:"last_match_at,omitempty"`
	LastMatchedRules   []string   `json:"last_matched_rules,omitempty"`
	LastScore          int        `json:"last_score,omitempty"`
	LastRequestID      string     `json:"last_request_id,omitempty"`

	// 四档加固的运行态：开关是否真正生效，以及各自的计数。
	ObfuscationEnabled  bool   `json:"obfuscation_enabled"`
	SessionEnabled      bool   `json:"session_enabled"`
	SessionBackend      string `json:"session_backend,omitempty"`
	OutputEnabled       bool   `json:"output_enabled"`
	OutputScannedTotal  int64  `json:"output_scanned_total"`
	OutputBlockedTotal  int64  `json:"output_blocked_total"`
	ConsensusEnabled    bool   `json:"consensus_enabled"`
	ConsensusMinEngines int    `json:"consensus_min_engines,omitempty"`
	ConsensusFailClosed bool   `json:"consensus_fail_closed"`
	CanaryEnabled       bool   `json:"canary_enabled"`
	LastConsensus       string `json:"last_consensus,omitempty"`

	// 语义引擎运行态：开关、模型版本、阈值与计数。
	SemanticEnabled          bool    `json:"semantic_enabled"`
	SemanticModel            string  `json:"semantic_model,omitempty"`
	SemanticModelVersion     string  `json:"semantic_model_version,omitempty"`
	SemanticThreshold        float64 `json:"semantic_threshold,omitempty"`
	SemanticScoredTotal      int64   `json:"semantic_scored_total"`
	SemanticHitTotal         int64   `json:"semantic_hit_total"`
	SemanticUnavailableTotal int64   `json:"semantic_unavailable_total"`
	SemanticLastScore        float64 `json:"semantic_last_score"`
	SemanticObserveOnly      bool    `json:"semantic_observe_only"`
}
