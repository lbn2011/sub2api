export type JailbreakGuardMode = 'off' | 'observe' | 'block'
export type JailbreakDecision = 'allow' | 'flag' | 'block'

// 四档加固能力，各自独立开关，默认全部关闭。
export interface JailbreakObfuscationConfig {
  enabled: boolean
  homoglyph: boolean
  leetspeak: boolean
  encodings: string[]
  cross_message: boolean
  cross_message_turns: number
}

export interface JailbreakSessionConfig {
  enabled: boolean
  window_seconds: number
  cumulative_threshold: number
  block_ttl_seconds: number
  max_score_per_turn: number
}

export interface JailbreakOutputConfig {
  enabled: boolean
  compliance_markers: boolean
  system_prompt_echo: boolean
  canary: boolean
  max_scan_runes: number
}

export interface JailbreakConsensusConfig {
  enabled: boolean
  min_engines: number
  fail_closed: boolean
}

export interface JailbreakGuardConfig {
  enabled: boolean
  mode: JailbreakGuardMode
  effective_mode: JailbreakGuardMode
  threshold: number
  all_groups: boolean
  group_ids: number[]
  disabled_rule_ids: string[]
  config_version: number
  updated_at: string
  updated_by: number
  change_summary: string
  obfuscation: JailbreakObfuscationConfig
  session: JailbreakSessionConfig
  output: JailbreakOutputConfig
  consensus: JailbreakConsensusConfig
}

export interface JailbreakGuardConfigDraft extends JailbreakGuardConfig {}

export interface JailbreakGuardUpdateRequest {
  expected_config_version: number
  enabled: boolean
  mode: JailbreakGuardMode
  threshold: number
  all_groups: boolean
  group_ids: number[]
  disabled_rule_ids: string[]
  obfuscation: JailbreakObfuscationConfig
  session: JailbreakSessionConfig
  output: JailbreakOutputConfig
  consensus: JailbreakConsensusConfig
}

export interface JailbreakRule {
  id: string
  category: string
  weight: number
  description: string
  enabled: boolean
}

export interface JailbreakRuleCatalog {
  rules: JailbreakRule[]
  threshold: number
}

export interface JailbreakMatch {
  rule_id: string
  category: string
  weight: number
  description: string
  excerpt: string
  start_rune: number
  end_rune: number
}

export interface JailbreakTestResult {
  kind: JailbreakDecision
  action: JailbreakDecision
  mode: JailbreakGuardMode
  score: number
  threshold: number
  scan_runes: number
  matches: JailbreakMatch[]
  latency_ms: number
}

export interface JailbreakGuardRuntime {
  effective_mode: JailbreakGuardMode
  risk_control_enabled: boolean
  config_version: number
  config_loaded_at?: string
  config_load_error?: string
  rule_count: number
  active_rule_count: number
  evaluated_total: number
  flagged_total: number
  blocked_total: number
  last_match_at?: string
  last_matched_rules?: string[]
  last_score?: number
  last_request_id?: string
  obfuscation_enabled: boolean
  session_enabled: boolean
  session_backend?: string
  output_enabled: boolean
  output_scanned_total: number
  output_blocked_total: number
  consensus_enabled: boolean
  consensus_min_engines?: number
  consensus_fail_closed: boolean
  canary_enabled: boolean
  last_consensus?: string
}

export interface JailbreakGuardGroup {
  id: number
  name: string
  status: 'active' | 'inactive'
  platform: string
}
