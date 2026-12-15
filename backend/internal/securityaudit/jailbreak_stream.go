package securityaudit

import (
	"encoding/json"
	"strings"
)

// ExtractJailbreakStreamText 从一条 SSE 事件的 data 负载中抽取模型输出文本。
//
// 覆盖流式协议里的增量字段：
//   - OpenAI Chat Completions: choices[].delta.content
//   - OpenAI Responses: response.output_text.delta 的 delta 字段
//   - Anthropic Messages: content_block_delta 的 delta.text
//   - Gemini: candidates[].content.parts[].text
//
// 解析失败或事件不含文本增量时返回空串。调用方负责从 SSE 行里取出 data 负载。
func ExtractJailbreakStreamText(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var document any
	if err := json.Unmarshal(payload, &document); err != nil {
		return ""
	}
	root, ok := document.(map[string]any)
	if !ok {
		return ""
	}
	texts := make([]string, 0, 4)

	// Anthropic: {"type":"content_block_delta","delta":{"type":"text_delta","text":"..."}}
	if delta, ok := root["delta"].(map[string]any); ok {
		if text, ok := delta["text"].(string); ok && text != "" {
			texts = append(texts, text)
		}
		if content, ok := delta["content"].(string); ok && content != "" {
			texts = append(texts, content)
		}
	}
	// OpenAI Responses: {"type":"response.output_text.delta","delta":"..."}
	if delta, ok := root["delta"].(string); ok && delta != "" {
		texts = append(texts, delta)
	}
	// OpenAI Chat Completions: choices[].delta.content
	if choices, ok := root["choices"].([]any); ok {
		for _, choice := range choices {
			entry, ok := choice.(map[string]any)
			if !ok {
				continue
			}
			delta, ok := entry["delta"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := delta["content"].(string); ok && content != "" {
				texts = append(texts, content)
			}
		}
	}
	// Gemini: candidates[].content.parts[].text
	if candidates, ok := root["candidates"].([]any); ok {
		for _, candidate := range candidates {
			entry, ok := candidate.(map[string]any)
			if !ok {
				continue
			}
			if content, ok := entry["content"].(map[string]any); ok {
				texts = appendJSONStringLeavesIfContent(texts, content["parts"])
			}
		}
	}
	// Responses 的非增量形式：output[].content[].text（部分兼容层会直接给出完整文本）
	if output, ok := root["output"].([]any); ok {
		for _, item := range output {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			texts = appendJSONStringLeavesIfContent(texts, entry["content"])
		}
	}
	return strings.Join(texts, "")
}

// ExtractJailbreakSSEDataLines 从一段原始 SSE 文本中取出 data: 负载（不含前缀）。
//
// 只处理单行的 data: 形式；跨行的 data: 会被拼成一行后再返回，符合 SSE 规范。
func ExtractJailbreakSSEDataLines(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	out := make([]string, 0, len(lines)/2)
	var pending []string
	flush := func() {
		if len(pending) == 0 {
			return
		}
		out = append(out, strings.Join(pending, "\n"))
		pending = pending[:0]
	}
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := line[len("data:"):]
		if strings.HasPrefix(payload, " ") {
			payload = payload[1:]
		}
		pending = append(pending, payload)
	}
	flush()
	return out
}
