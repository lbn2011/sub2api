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
)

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
}

// UpdateJailbreakGuardConfigRequest 是管理端保存配置的请求体。
type UpdateJailbreakGuardConfigRequest struct {
	ExpectedConfigVersion int64    `json:"expected_config_version" binding:"required"`
	Enabled               bool     `json:"enabled"`
	Mode                  string   `json:"mode"`
	Threshold             int      `json:"threshold"`
	AllGroups             bool     `json:"all_groups"`
	GroupIDs              []int64  `json:"group_ids"`
	DisabledRuleIDs       []string `json:"disabled_rule_ids"`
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

// JailbreakVerdict 是单次请求的破甲检测结论。
type JailbreakVerdict struct {
	Kind      DecisionKind     `json:"kind"`
	Action    string           `json:"action"`
	Mode      string           `json:"mode"`
	Score     int              `json:"score"`
	Threshold int              `json:"threshold"`
	ScanRunes int              `json:"scan_runes"`
	Matches   []JailbreakMatch `json:"matches,omitempty"`
	LatencyMS int              `json:"latency_ms"`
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
}
