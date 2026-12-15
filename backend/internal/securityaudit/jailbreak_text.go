package securityaudit

import (
	"encoding/json"
	"strings"
)

// ExtractJailbreakScanText 抽取请求中所有客户端可控文本，供破甲检测扫描。
//
// 它复用 Prompt Audit 的协议抽取器，因此 Anthropic Messages、OpenAI Chat
// Completions / Responses（含 WebSocket 帧）、Gemini、图片/视频提示词等协议
// 都能被同一套规则覆盖；抽取顺序把最新一轮用户输入放在最前面。请求体不是
// JSON 或没有文本时返回空串，此时调用方按“无可扫描内容”放行。
func ExtractJailbreakScanText(req Request) string {
	segments := ExtractJailbreakScanSegments(req)
	if len(segments) == 0 {
		return ""
	}
	return strings.Join(segments, "\n\n")
}

// ExtractJailbreakScanSegments 抽取逐轮文本片段（最新一轮在前）。
//
// 与 ExtractJailbreakScanText 的差别在于保留分段结构：跨消息拆包检测需要知道
// 每一轮各自是什么，才能判断"拆开的两半拼起来才构成攻击"。
func ExtractJailbreakScanSegments(req Request) []string {
	if len(req.Body) == 0 {
		return nil
	}
	var document any
	if err := json.Unmarshal(req.Body, &document); err != nil {
		return nil
	}
	segments := extractProtocolSegments(req.Protocol, document)
	return normalizeSegmentsLatestUserFirst(segments)
}
