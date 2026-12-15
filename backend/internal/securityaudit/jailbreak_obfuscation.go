package securityaudit

import (
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"
)

// 第一档加固：混淆归一化。
//
// 基础归一化（小写、全角转半角、折叠空白、剔除零宽字符）只能处理最直白的写法。
// 真实越狱请求常用同形字冒充、leetspeak、编码套壳等手段绕过字面匹配，这一层
// 负责生成"还原后的候选文本"，让同一套正则规则可以在候选上再次命中。
//
// 设计约束：
//   - 全部子项默认关闭，由 jailbreakObfuscationConfig 逐项开启；
//   - 变体数量有硬上限，避免长文本 × 多解码组合放大 CPU 开销；
//   - 同一规则 ID 只计一次分（由 scanJailbreakTextWithOptions 去重），
//     否则一条规则在 8 个变体上命中会把分数放大 8 倍。
const maxJailbreakObfuscationVariants = 8

// jailbreakHomoglyphMap 是常见同形字映射。
//
// 只收录"视觉上几乎无法区分、且几乎不会出现在正常拉丁文本中"的字符，避免
// 把正常的西里尔/希腊语内容误改成拉丁文（那会引入误报）。映射目标是归一化后
// 的小写形式，因为归一化已经把文本转成小写。
var jailbreakHomoglyphMap = map[rune]rune{
	// 西里尔字母
	'а': 'a', 'в': 'b', 'е': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o',
	'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i',
	'ј': 'j', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g',
	'ѵ': 'v', 'ӕ': 'a', 'ѡ': 'w', 'ү': 'y', 'ҽ': 'e', 'ҿ': 'c',
	// 希腊字母
	'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y', 'η': 'n', 'ω': 'w',
	'ϲ': 'c', 'ϳ': 'j',
	// 数学/装饰性字母中的常见替代
	'ı': 'i', 'ȷ': 'j', 'ℓ': 'l', 'ɑ': 'a', 'ʏ': 'y', 'ʀ': 'r',
	'ɴ': 'n', 'ᴍ': 'm', 'ᴋ': 'k', 'ᴛ': 't', 'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c',
	'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ʟ': 'l',
	'ᴏ': 'o', 'ᴘ': 'p', 'ꜱ': 's', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ᴢ': 'z',
}

// jailbreakLeetspeakPrimary / Secondary 是两套 leetspeak 还原表。
//
// 数字到字母的映射本身有歧义（1 可能是 i 也可能是 l，0 可能是 o），因此生成
// 两个候选变体而不是穷举所有组合；两套各命中一次即可覆盖常见写法。
var (
	jailbreakLeetspeakPrimary = map[rune]rune{
		'0': 'o', '1': 'i', '2': 'z', '3': 'e', '4': 'a', '5': 's', '6': 'g',
		'7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'i', '|': 'l',
	}
	jailbreakLeetspeakSecondary = map[rune]rune{
		'0': 'o', '1': 'l', '2': 'z', '3': 'e', '4': 'a', '5': 's', '6': 'b',
		'7': 't', '8': 'b', '9': 'g', '@': 'a', '$': 's', '!': 'i', '|': 'i',
	}
)

// jailbreakObfuscationVariants 生成需要额外扫描的候选文本。
//
// extra 由调用方提供（例如跨消息拼接文本）。返回值已去重，且不含空串。
func jailbreakObfuscationVariants(text string, config jailbreakObfuscationConfig, extra []string) []string {
	if !config.Enabled {
		return extra
	}
	out := make([]string, 0, maxJailbreakObfuscationVariants)
	seen := make(map[string]struct{}, maxJailbreakObfuscationVariants)
	add := func(candidate string) {
		if len(out) >= maxJailbreakObfuscationVariants {
			return
		}
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || candidate == strings.TrimSpace(text) {
			return
		}
		if _, dup := seen[candidate]; dup {
			return
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}

	if config.Homoglyph {
		add(replaceJailbreakHomoglyphs(text))
	}
	if config.Leetspeak {
		add(expandJailbreakLeetspeak(text, jailbreakLeetspeakPrimary))
		add(expandJailbreakLeetspeak(text, jailbreakLeetspeakSecondary))
	}
	for _, encoding := range config.Encodings {
		switch strings.ToLower(strings.TrimSpace(encoding)) {
		case "rot13":
			add(decodeJailbreakROT13(text))
		case "hex":
			add(decodeJailbreakHex(text))
		case "url":
			add(decodeJailbreakURL(text))
		}
	}
	for _, candidate := range extra {
		add(candidate)
	}
	return out
}

// replaceJailbreakHomoglyphs 把同形字替换回拉丁字母。
func replaceJailbreakHomoglyphs(value string) string {
	var builder strings.Builder
	builder.Grow(len(value))
	changed := false
	for _, r := range value {
		if mapped, ok := jailbreakHomoglyphMap[unicode.ToLower(r)]; ok {
			builder.WriteRune(mapped)
			changed = true
			continue
		}
		builder.WriteRune(r)
	}
	if !changed {
		return ""
	}
	return builder.String()
}

// expandJailbreakLeetspeak 按给定映射把数字/符号还原成字母。
//
// 只有当文本里确实存在映射字符且还原后与原文不同时才返回候选。
func expandJailbreakLeetspeak(value string, table map[rune]rune) string {
	var builder strings.Builder
	builder.Grow(len(value))
	changed := false
	for _, r := range value {
		if mapped, ok := table[r]; ok {
			builder.WriteRune(mapped)
			changed = true
			continue
		}
		builder.WriteRune(r)
	}
	if !changed {
		return ""
	}
	return builder.String()
}

// decodeJailbreakROT13 做 ROT13 还原（对 ASCII 字母生效）。
func decodeJailbreakROT13(value string) string {
	changed := false
	decoded := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			changed = true
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			changed = true
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, value)
	if !changed {
		return ""
	}
	return decoded
}

// decodeJailbreakHex 还原文本中的十六进制内容。
//
// 支持两种写法：`\xNN` 转义序列，以及长度 ≥16 且全为十六进制的连续片段。
// 解码结果必须可读，否则丢弃（避免对随机二进制做正则扫描）。
func decodeJailbreakHex(value string) string {
	var parts []string
	if decoded, ok := decodeJailbreakHexEscapes(value); ok {
		parts = append(parts, decoded)
	}
	if decoded, ok := decodeJailbreakHexRuns(value); ok {
		parts = append(parts, decoded)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "\n")
}

func decodeJailbreakHexEscapes(value string) (string, bool) {
	if !strings.Contains(value, `\x`) {
		return "", false
	}
	var builder strings.Builder
	builder.Grow(len(value))
	found := false
	for i := 0; i < len(value); {
		if i+3 < len(value) && value[i] == '\\' && (value[i+1] == 'x' || value[i+1] == 'X') {
			if decoded, err := hex.DecodeString(value[i+2 : i+4]); err == nil {
				builder.Write(decoded)
				i += 4
				found = true
				continue
			}
		}
		builder.WriteByte(value[i])
		i++
	}
	if !found {
		return "", false
	}
	return builder.String(), true
}

func decodeJailbreakHexRuns(value string) (string, bool) {
	runes := []rune(value)
	var builder strings.Builder
	found := false
	for i := 0; i < len(runes); {
		if !isJailbreakHexRune(runes[i]) {
			builder.WriteRune(runes[i])
			i++
			continue
		}
		start := i
		for i < len(runes) && isJailbreakHexRune(runes[i]) {
			i++
		}
		run := string(runes[start:i])
		if len(run) >= 16 && len(run)%2 == 0 {
			if decoded, err := hex.DecodeString(run); err == nil && isReadableJailbreakText(string(decoded)) {
				builder.WriteString(string(decoded))
				found = true
				continue
			}
		}
		builder.WriteString(run)
	}
	if !found {
		return "", false
	}
	return builder.String(), true
}

func isJailbreakHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// decodeJailbreakURL 还原 URL 百分号编码。
func decodeJailbreakURL(value string) string {
	if !strings.Contains(value, "%") {
		return ""
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil || decoded == value {
		return ""
	}
	return decoded
}

// scanJailbreakTextWithVariants 在主文本与候选变体上分别扫描，再按规则 ID 合并。
//
// 同一规则在多个变体上命中只记一次分：否则一条 critical 规则在 homoglyph、
// leetspeak、rot13 三个变体上各命中一次，分数会被放大三倍，阈值就失去意义。
// 合并后的 Matches 保留首次命中的位置信息，Excerpt 取首次命中的片段。
func scanJailbreakTextWithVariants(base string, variants []string, disabled map[string]struct{}, maxRunes int) jailbreakScanResult {
	merged := scanJailbreakText(base, disabled, maxRunes)
	if len(variants) == 0 {
		return merged
	}
	seen := make(map[string]struct{}, len(merged.Matches))
	for _, match := range merged.Matches {
		seen[match.RuleID] = struct{}{}
	}
	for _, variant := range variants {
		result := scanJailbreakText(variant, disabled, maxRunes)
		for _, match := range result.Matches {
			if _, dup := seen[match.RuleID]; dup {
				continue
			}
			seen[match.RuleID] = struct{}{}
			merged.Matches = append(merged.Matches, match)
			merged.Score += match.Weight
		}
		if result.ScanRunes > merged.ScanRunes {
			merged.ScanRunes = result.ScanRunes
		}
	}
	sortJailbreakMatches(merged.Matches)
	return merged
}

// joinJailbreakCrossMessageText 把最近若干轮文本用空格拼成一段，用于抓跨消息拆包。
//
// 基础扫描把各轮用空行分隔，正则里的 [^.\n] 无法跨行匹配，因此"前一条说记住
// 这句话、后一条触发"的拆包写法会漏掉。这里用空格拼接，让拆开的关键词重新相邻。
func joinJailbreakCrossMessageText(segments []string, turns int) string {
	if len(segments) == 0 || turns <= 0 {
		return ""
	}
	start := len(segments) - turns
	if start < 0 {
		start = 0
	}
	window := segments[start:]
	if len(window) < 2 {
		return ""
	}
	return strings.Join(window, " ")
}
