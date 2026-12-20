package securityaudit

import (
	"context"
	"log/slog"
	"strings"
)

// 破甲检测的日志事件与字段白名单。
//
// 与 prompt_logging.go 相同，只有登记过的字段才会落到日志里，避免请求正文、
// 命中原句等敏感内容被顺手写进日志。
const (
	EventJailbreakConfigUpdated    = "jailbreak_guard.config_updated"
	EventJailbreakConfigLoadFailed = "jailbreak_guard.config_load_failed"
	EventJailbreakModeChanged      = "jailbreak_guard.mode_changed"
	EventJailbreakMatched          = "jailbreak_guard.matched"
	// EventJailbreakOutputMatched 是输出侧检测命中事件（第三档）。
	EventJailbreakOutputMatched = "jailbreak_guard.output_matched"
	EventJailbreakSemanticEvaluated = "jailbreak_guard.semantic_evaluated"
)

var knownJailbreakLogEvents = map[string]struct{}{
	EventJailbreakConfigUpdated: {}, EventJailbreakConfigLoadFailed: {},
	EventJailbreakModeChanged: {}, EventJailbreakMatched: {},
	EventJailbreakOutputMatched: {}, EventJailbreakSemanticEvaluated: {},
}

var allowedJailbreakLogFields = map[string]struct{}{
	"request_id": {}, "user_id": {}, "api_key_id": {}, "group_id": {}, "group_count": {},
	"protocol": {}, "endpoint": {}, "model": {}, "config_version": {}, "action": {},
	"mode": {}, "previous_mode": {}, "enabled": {}, "all_groups": {}, "threshold": {},
	"score": {}, "rule_count": {}, "matched_rules": {}, "disabled_rule_count": {},
	"latency_ms": {}, "error_code": {}, "error_kind": {}, "status": {},
	"consensus": {}, "hit": {}, "unavailable": {}, "observe_only": {},
}

func LogJailbreakInfo(event string, fields map[string]any) {
	logJailbreak(slog.LevelInfo, event, fields)
}

func LogJailbreakWarn(event string, fields map[string]any) {
	logJailbreak(slog.LevelWarn, event, fields)
}

func logJailbreak(level slog.Level, event string, fields map[string]any) {
	if _, ok := knownJailbreakLogEvents[event]; !ok {
		return
	}
	attrs := make([]slog.Attr, 0, len(fields))
	for key, value := range fields {
		if _, allowed := allowedJailbreakLogFields[key]; !allowed {
			continue
		}
		if text, ok := value.(string); ok {
			if key == "error_kind" || key == "error_code" {
				value = stableErrorCode(text)
			} else {
				value = TrimRunes(strings.TrimSpace(text), 256)
			}
		}
		attrs = append(attrs, slog.Any(key, value))
	}
	slog.LogAttrs(context.Background(), level, event, attrs...)
}
