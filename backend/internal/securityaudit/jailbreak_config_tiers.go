package securityaudit

import (
	"fmt"
	"strings"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// 四档加固的配置归一化与合并。
//
// 约定：
//   - 每个子档位都有一个 Enabled 开关，默认 false，互不依赖；
//   - 数值项在零值时填入默认值（而不是钳到最小值），这样"没配置"与
//     "显式配置成最小值"可以区分；
//   - 越界值钳制到 [Min, Max]，非法枚举值回落到默认值；
//   - 管理端保存时四个档位字段是指针：nil 表示"沿用当前值"。

// jailbreakObfuscationEncodingSet 是允许的编码还原方式。
var jailbreakObfuscationEncodingSet = map[string]struct{}{
	"rot13": {},
	"hex":   {},
	"url":   {},
}

// normalizeJailbreakObfuscationConfig 归一化第一档配置。
func normalizeJailbreakObfuscationConfig(config jailbreakObfuscationConfig) jailbreakObfuscationConfig {
	config.Encodings = normalizeJailbreakEncodings(config.Encodings)
	if config.CrossMessageTurns <= 0 {
		config.CrossMessageTurns = DefaultJailbreakCrossMessageTurns
	}
	if config.CrossMessageTurns < MinJailbreakCrossMessageTurns {
		config.CrossMessageTurns = MinJailbreakCrossMessageTurns
	}
	if config.CrossMessageTurns > MaxJailbreakCrossMessageTurns {
		config.CrossMessageTurns = MaxJailbreakCrossMessageTurns
	}
	if !config.Enabled {
		// 关闭时不保留子项，避免界面展示"已勾选但未生效"的歧义状态。
		return jailbreakObfuscationConfig{Enabled: false, CrossMessageTurns: config.CrossMessageTurns}
	}
	return config
}

func normalizeJailbreakEncodings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		if _, ok := jailbreakObfuscationEncodingSet[value]; !ok {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// normalizeJailbreakSessionConfig 归一化第二档配置。
func normalizeJailbreakSessionConfig(config jailbreakSessionConfig) jailbreakSessionConfig {
	config.WindowSeconds = clampJailbreakInt(config.WindowSeconds, DefaultJailbreakSessionWindowSeconds, MinJailbreakSessionWindowSeconds, MaxJailbreakSessionWindowSeconds)
	config.CumulativeThreshold = clampJailbreakInt(config.CumulativeThreshold, DefaultJailbreakSessionThreshold, MinJailbreakSessionThreshold, MaxJailbreakSessionThreshold)
	config.BlockTTLSeconds = clampJailbreakInt(config.BlockTTLSeconds, DefaultJailbreakSessionBlockTTLSeconds, MinJailbreakSessionBlockTTLSeconds, MaxJailbreakSessionBlockTTLSeconds)
	config.MaxScorePerTurn = clampJailbreakInt(config.MaxScorePerTurn, DefaultJailbreakSessionMaxScorePerTurn, 1, MaxJailbreakSessionMaxScorePerTurn)
	return config
}

// normalizeJailbreakOutputConfig 归一化第三档配置。
func normalizeJailbreakOutputConfig(config jailbreakOutputConfig) jailbreakOutputConfig {
	config.MaxScanRunes = clampJailbreakInt(config.MaxScanRunes, DefaultJailbreakOutputMaxScanRunes, 1, MaxJailbreakOutputMaxScanRunes)
	return config
}

// normalizeJailbreakConsensusConfig 归一化第四档配置。
func normalizeJailbreakConsensusConfig(config jailbreakConsensusConfig) jailbreakConsensusConfig {
	config.MinEngines = clampJailbreakInt(config.MinEngines, DefaultJailbreakConsensusMinEngines, MinJailbreakConsensusMinEngines, MaxJailbreakConsensusMinEngines)
	return config
}

// clampJailbreakInt 在零值时填默认值，否则钳制到 [min, max]。
func clampJailbreakInt(value, fallback, min, max int) int {
	if value == 0 {
		return fallback
	}
	if value < min {
		return min
	}
	if value > max {
		return max
	}
	return value
}

// mergeJailbreakTierConfigs 把请求里非 nil 的档位合并进当前配置。
//
// 语义：nil 沿用当前值（管理端只想改阈值时不会误关已开启的档位）。
func mergeJailbreakTierConfigs(current jailbreakStorageConfig, req UpdateJailbreakGuardConfigRequest) jailbreakStorageConfig {
	next := current
	if req.Obfuscation != nil {
		next.Obfuscation = *req.Obfuscation
	}
	if req.Session != nil {
		next.Session = *req.Session
	}
	if req.Output != nil {
		next.Output = *req.Output
	}
	if req.Consensus != nil {
		next.Consensus = *req.Consensus
	}
	return next
}

// validateJailbreakTierConfigs 校验四档配置，返回面向管理端的可读错误。
func validateJailbreakTierConfigs(config jailbreakStorageConfig) error {
	if config.Session.Enabled {
		if config.Session.CumulativeThreshold < config.Threshold {
			return infraerrors.BadRequest("jailbreak_guard_session_threshold_invalid",
				fmt.Sprintf("会话累计阈值（%d）不能低于单轮阈值（%d），否则会话档位会先于单轮档位触发",
					config.Session.CumulativeThreshold, config.Threshold))
		}
	}
	if config.Consensus.Enabled && config.Consensus.MinEngines > jailbreakConsensusEngineCount() {
		return infraerrors.BadRequest("jailbreak_guard_consensus_min_engines_invalid",
			fmt.Sprintf("投票最少命中引擎数不能超过可用引擎数（%d）", jailbreakConsensusEngineCount()))
	}
	if config.Output.Enabled && !config.Output.ComplianceMarkers && !config.Output.Canary && !config.Output.SystemPromptEcho {
		return infraerrors.BadRequest("jailbreak_guard_output_scope_required",
			"开启输出侧检测时至少要选择一种检测项（顺从标记 / 系统提示词回显 / 系统提示词金丝雀）")
	}
	if config.Obfuscation.Enabled && !config.Obfuscation.Homoglyph && !config.Obfuscation.Leetspeak &&
		len(config.Obfuscation.Encodings) == 0 && !config.Obfuscation.CrossMessage {
		return infraerrors.BadRequest("jailbreak_guard_obfuscation_scope_required",
			"开启混淆归一化时至少要选择一种还原方式（同形字 / leetspeak / 编码 / 跨消息）")
	}
	return nil
}

// describeJailbreakTiers 生成档位开关的变更摘要，供审计与日志使用。
func describeJailbreakTiers(current, next jailbreakStorageConfig) []string {
	parts := make([]string, 0, 4)
	appendTier := func(name string, before, after bool) {
		if before != after {
			parts = append(parts, fmt.Sprintf("%s %t→%t", name, before, after))
		}
	}
	appendTier("obfuscation", current.Obfuscation.Enabled, next.Obfuscation.Enabled)
	appendTier("session", current.Session.Enabled, next.Session.Enabled)
	appendTier("output", current.Output.Enabled, next.Output.Enabled)
	appendTier("consensus", current.Consensus.Enabled, next.Consensus.Enabled)
	appendTier("semantic", current.Semantic.Enabled, next.Semantic.Enabled)
	return parts
}
