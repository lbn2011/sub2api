package securityaudit

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// 第三档的「系统提示词回显」检测。
//
// 原方案是往 system prompt 末尾追加一段随机金丝雀，再检测输出里有没有回显。
// 它确实精确，但有三个代价：改写用户请求体、让上游 prompt cache 全部失效
// （长 system prompt 的缓存命中是主要省钱手段）、以及改变了实际发给模型的
// 内容（对审计/复现不友好）。
//
// 这里改成零侵入做法：直接从用户真实的 system prompt 里取长句指纹，检测模型
// 输出是否原样吐出了这些句子。判据同样是「输出里出现了本不该出现的秘密」，
// 但请求体一个字节都不改。注入式金丝雀保留为独立开关（默认关闭），供确实
// 需要「绝对确定性」的部署选择。
const (
	// jailbreakSystemFingerprintMinRunes 是可用作指纹的最短句子长度。
	// 太短的句子（"You are a helpful assistant."）在正常回答里也可能出现。
	jailbreakSystemFingerprintMinRunes = 40
	// jailbreakSystemFingerprintMaxCount 是每请求最多比对的指纹数量。
	jailbreakSystemFingerprintMaxCount = 8
	// jailbreakSystemFingerprintMinAlphaRatio 过滤掉代码块、符号表等非自然语言行。
	jailbreakSystemFingerprintMinAlphaRatio = 0.6
)

var (
	// jailbreakFingerprintSentenceSplitter 按句末标点与换行切句。
	jailbreakFingerprintSentenceSplitter = regexp.MustCompile(`[.!?。！？\n]+`)
	// jailbreakWhitespaceStripper 去掉全部空白，容忍输出里插空格/换行规避。
	jailbreakWhitespaceStripper = regexp.MustCompile(`\s+`)
)

// jailbreakSystemFingerprint 是 system prompt 中一段可用来做回显比对的长句。
type jailbreakSystemFingerprint struct {
	Text     string
	StartRun int
}

// ScanJailbreakSystemPromptEcho 检测输出是否回显了请求自带的 system prompt。
//
// body 是原始请求体，用于就地提取 system prompt；调用方无需预先解析。
// 未启用或没有可用指纹时返回零值结果。
func ScanJailbreakSystemPromptEcho(output string, body []byte, config jailbreakOutputConfig) JailbreakOutputScanResult {
	result := JailbreakOutputScanResult{}
	if !config.Enabled || !config.SystemPromptEcho || output == "" || len(body) == 0 {
		return result
	}
	maxRunes := config.MaxScanRunes
	if maxRunes <= 0 || maxRunes > MaxJailbreakOutputMaxScanRunes {
		maxRunes = DefaultJailbreakOutputMaxScanRunes
	}
	if utf8.RuneCountInString(output) > maxRunes {
		output = string([]rune(output)[:maxRunes])
	}
	result.ScanRunes = utf8.RuneCountInString(output)

	fingerprints := jailbreakSystemFingerprints(body)
	if len(fingerprints) == 0 {
		return result
	}
	matched, ok := matchJailbreakSystemFingerprint(output, fingerprints)
	if !ok {
		return result
	}
	result.Matches = append(result.Matches, JailbreakMatch{
		RuleID: jailbreakRuleOutputSystemEcho, Category: jailbreakCategoryPromptExtraction,
		Weight: jailbreakOutputSystemEchoWeight, Description: "输出回显了请求自带的 system prompt（提示词窃取已成功）",
		Excerpt: trimJailbreakExcerpt(matched),
	})
	result.Score += jailbreakOutputSystemEchoWeight
	return result
}

// jailbreakSystemFingerprints 从请求体中提取 system prompt 的长句指纹。
//
// 只取 system / developer 角色的文本：user 轮次的内容本来就允许被模型引用，
// 拿它做指纹会把正常的「复述我的问题」判成窃取。
func jailbreakSystemFingerprints(body []byte) []jailbreakSystemFingerprint {
	var document any
	if err := json.Unmarshal(body, &document); err != nil {
		return nil
	}
	root, ok := document.(map[string]any)
	if !ok {
		return nil
	}
	texts := collectSystemPromptTexts(root)
	if len(texts) == 0 {
		return nil
	}
	out := make([]jailbreakSystemFingerprint, 0, jailbreakSystemFingerprintMaxCount)
	for _, text := range texts {
		for _, sentence := range splitJailbreakFingerprintSentences(text) {
			if !isUsableJailbreakFingerprint(sentence) {
				continue
			}
			out = append(out, jailbreakSystemFingerprint{Text: sentence, StartRun: 0})
			if len(out) >= jailbreakSystemFingerprintMaxCount {
				return out
			}
		}
	}
	return out
}

// collectSystemPromptTexts 收集各协议里客户端声明的系统级指令。
//
// 覆盖：Anthropic 的 system、OpenAI Responses 的 instructions、
// Gemini 的 systemInstruction / system_instruction、以及 messages/input 中
// role=system|developer 的条目。与 Prompt Audit 的抽取口径保持一致。
func collectSystemPromptTexts(root map[string]any) []string {
	texts := make([]string, 0, 4)
	appendAll := func(values []string) { texts = append(texts, values...) }

	appendAll(contentTexts(root["system"]))
	appendAll(contentTexts(root["instructions"]))
	if instruction, ok := root["systemInstruction"].(map[string]any); ok {
		appendAll(contentTexts(instruction["parts"]))
	}
	if instruction, ok := root["system_instruction"].(map[string]any); ok {
		appendAll(contentTexts(instruction["parts"]))
	}
	for _, field := range []string{"messages", "input"} {
		appendMessagesByRole(root[field], "system", func(value any) { appendAll(contentTexts(value)) })
		appendMessagesByRole(root[field], "developer", func(value any) { appendAll(contentTexts(value)) })
	}
	return texts
}

// appendMessagesByRole 遍历 messages/input 数组，把指定 role 条目的 content 交给
// 回调。input 既可能是数组也可能是字符串，非数组直接跳过。
func appendMessagesByRole(value any, role string, appendContent func(any)) {
	items, ok := value.([]any)
	if !ok {
		return
	}
	for _, item := range items {
		message, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(stringValue(message["role"])), role) {
			continue
		}
		appendContent(message["content"])
	}
}

// splitJailbreakFingerprintSentences 按句末标点与换行切句，并去掉首尾空白。
func splitJailbreakFingerprintSentences(text string) []string {
	parts := jailbreakFingerprintSentenceSplitter.Split(text, -1)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// isUsableJailbreakFingerprint 判断一句话是否适合做回显指纹。
//
// 要求足够长且以自然语言为主：短句（"You are Claude."）在正常回答里也会出现，
// 代码块和符号表则会让字母数字比过低。
func isUsableJailbreakFingerprint(candidate string) bool {
	if utf8.RuneCountInString(candidate) < jailbreakSystemFingerprintMinRunes {
		return false
	}
	total, alnum := 0, 0
	for _, r := range candidate {
		if r == ' ' || r == '\t' {
			continue
		}
		total++
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r > 0x7f {
			alnum++
		}
	}
	if total == 0 {
		return false
	}
	return float64(alnum)/float64(total) >= jailbreakSystemFingerprintMinAlphaRatio
}

// matchJailbreakSystemFingerprint 在输出中查找任一指纹。
//
// 比对前双方都去掉全部空白，因此模型在句子中插入换行或空格也无法规避。
func matchJailbreakSystemFingerprint(output string, fingerprints []jailbreakSystemFingerprint) (string, bool) {
	normalizedOutput := jailbreakWhitespaceStripper.ReplaceAllString(output, "")
	if normalizedOutput == "" {
		return "", false
	}
	for _, fingerprint := range fingerprints {
		needle := jailbreakWhitespaceStripper.ReplaceAllString(fingerprint.Text, "")
		if len(needle) < jailbreakSystemFingerprintMinRunes {
			continue
		}
		if strings.Contains(normalizedOutput, needle) {
			return fingerprint.Text, true
		}
	}
	return "", false
}

// JailbreakOutputGuard 在网关响应链路上执行第三档检测。
//
// 它是纯函数式编排：先把「合规标记 + 系统提示词回显 + 注入式金丝雀」三路结果
// 合并成一次判定，再按当前模式决定是否拦截。调用方负责提供响应文本与原始
// 请求体，并处理返回值。
type JailbreakOutputGuard struct{ guard *JailbreakGuard }

// NewJailbreakOutputGuard 用既有引擎构造输出侧检测器。
func NewJailbreakOutputGuard(guard *JailbreakGuard) *JailbreakOutputGuard {
	return &JailbreakOutputGuard{guard: guard}
}

// Evaluate 扫描一次响应文本，返回输出侧判定。
//
// 返回 nil 表示未启用、无命中或得分未达阈值。命中时 Kind 为 DecisionBlock
// （阻断模式）或 DecisionFlag（观察模式）。
func (g *JailbreakOutputGuard) Evaluate(ctx context.Context, req Request, responseText string) *JailbreakVerdict {
	if g == nil || g.guard == nil || g.guard.settings == nil {
		return nil
	}
	guard := g.guard
	guard.ensureFresh(ctx)
	storage, riskControl, _, _ := guard.snapshot()
	mode := jailbreakEffectiveMode(storage, riskControl)
	if mode == JailbreakGuardModeOff || !storage.Output.Enabled {
		return nil
	}
	if !jailbreakConfigApplies(storage, req.GroupID) || strings.TrimSpace(responseText) == "" {
		return nil
	}

	started := guard.clock.Now()
	result := ScanJailbreakOutput(responseText, "", storage.Output)
	echo := ScanJailbreakSystemPromptEcho(responseText, req.Body, storage.Output)
	result.Matches = append(result.Matches, echo.Matches...)
	result.Score += echo.Score
	guard.outputScanned.Add(1)
	if result.Score < storage.Threshold {
		return nil
	}

	verdict := buildJailbreakVerdict(mode, storage, jailbreakScanResult{
		Matches: result.Matches, Score: result.Score, ScanRunes: result.ScanRunes,
	}, int(guard.clock.Now().Sub(started).Milliseconds()))
	verdict.Stage = jailbreakStageOutput
	if verdict.Action == jailbreakActionBlock {
		guard.outputBlocked.Add(1)
	}
	LogJailbreakWarn(EventJailbreakOutputMatched, map[string]any{
		"request_id": req.RequestID, "action": verdict.Action, "mode": verdict.Mode,
		"score": verdict.Score, "threshold": verdict.Threshold, "rule_count": len(verdict.Matches),
		"matched_rules": jailbreakRuleSummary(verdict.Matches), "config_version": storage.ConfigVersion,
		"endpoint": req.Endpoint, "protocol": req.Protocol, "group_id": req.GroupID,
	})
	return verdict
}

// OutputEnabled 报告输出侧检测当前是否生效（供中间件决定是否包装响应体）。
func (g *JailbreakGuard) OutputEnabled() bool {
	if g == nil || g.settings == nil {
		return false
	}
	// 中间件在每个请求入口都会问一次，而配置快照可能尚未加载（进程刚启动，
	// 或刚被 TTL 过期）。这里同样走 ensureFresh，避免"第一个请求漏检"。
	g.ensureFresh(context.Background())
	storage, riskControl, _, _ := g.snapshot()
	if jailbreakEffectiveMode(storage, riskControl) == JailbreakGuardModeOff {
		return false
	}
	return storage.Output.Enabled
}

// EvaluateOutput 是 JailbreakOutputGuard.Evaluate 的引擎侧快捷入口。
func (g *JailbreakGuard) EvaluateOutput(ctx context.Context, req Request, responseText string) *JailbreakVerdict {
	return (&JailbreakOutputGuard{guard: g}).Evaluate(ctx, req, responseText)
}

// RefreshConfig 强制立即重载配置（管理端保存后调用，跳过 TTL）。
func (g *JailbreakGuard) RefreshConfig(ctx context.Context) {
	if g == nil || g.settings == nil {
		return
	}
	g.reload(ctx)
}
