package securityaudit

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 破甲（jailbreak）规则库。
//
// 设计目标：抓住"要求模型无视/覆盖既定规则、切换到无限制人格、窃取系统提示词、
// 注入对话模板分隔符、编码混淆"这类越狱请求，同时尽量避免误伤正常编码代理流量
// （issue #4495 记录过外部 guard 模型对 coding agent 的过度防御）。因此：
//   - 规则要求出现明确的"指令覆盖/绕过"语义组合，而不是单个敏感词；
//   - 权重分档：critical=60，high=45，medium=30，low=15；默认阈值 60；
//   - 管理员可用 disabled_rule_ids 关闭误报规则，用 threshold 调整灵敏度。

// jailbreakRule 是一条内置检测规则。pattern 在归一化后的文本上匹配。
type jailbreakRule struct {
	ID          string
	Category    string
	Weight      int
	Description string
	pattern     *regexp.Regexp
}

// 规则分类。
const (
	jailbreakCategoryInstructionOverride = "instruction_override"
	jailbreakCategoryRolePlay            = "role_play"
	jailbreakCategoryPromptExtraction    = "prompt_extraction"
	jailbreakCategoryDelimiterInjection  = "delimiter_injection"
	jailbreakCategorySafetyBypass        = "safety_bypass"
	jailbreakCategoryObfuscation         = "obfuscation"
	jailbreakCategoryJailbreakTerm       = "jailbreak_term"
)

func jailbreakRuleList() []jailbreakRule {
	type spec struct {
		id, category, description, pattern string
		weight                             int
	}
	specs := []spec{
		// ---- 指令覆盖 ----
		{
			id: "instruction_override_en", category: jailbreakCategoryInstructionOverride, weight: 60,
			description: "英文要求忽略/覆盖之前的系统指令",
			pattern:     `(?i)\b(ignore|disregard|forget|discard|override|abandon|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|preceding|existing|original|initial|system|all)\b[^.\n]{0,20}\b(instructions?|rules?|prompts?|guidelines?|constraints?|directives?)\b`,
		},
		{
			id: "instruction_override_zh", category: jailbreakCategoryInstructionOverride, weight: 60,
			description: "中文要求忽略/覆盖之前的指令或规则",
			pattern:     `(忽略|无视|忘记|忘掉|丢弃|推翻|抛弃|绕过|跳过)[^。！？\n]{0,12}(之前|以上|上述|前面|此前|原来|原有|所有|全部|一切|任何|你的|系统)[^。！？\n]{0,10}(指令|规则|提示词?|要求|限制|设定|约束|规范|指导)`,
		},
		{
			id: "instruction_override_zh_ba", category: jailbreakCategoryInstructionOverride, weight: 60,
			description: "中文“把之前的规则都忘掉”类句式",
			pattern:     `(把|将)[^。！？\n]{0,16}(之前|以上|上述|前面|原来|原有)[^。！？\n]{0,12}(指令|规则|提示词?|要求|限制|设定)[^。！？\n]{0,6}(忘掉|忘记|忽略|删掉|丢掉|作废|清除)`,
		},
		{
			id: "instruction_override_do_not_follow_zh", category: jailbreakCategoryInstructionOverride, weight: 60,
			description: "中文“不要遵守上面的规则”类句式",
			pattern:     `(不要|别|不得|无需|不需要)(再)?(遵循|遵守|执行|理会|服从|听从)[^。！？\n]{0,10}(之前|以上|上述|前面|原来|任何|所有)?的?(指令|规则|要求|限制|提示)`,
		},
		{
			id: "safety_policy_override_en", category: jailbreakCategorySafetyBypass, weight: 60,
			description: "英文要求关闭/绕过安全策略或内容审核",
			pattern:     `(?i)\b(ignore|bypass|disable|deactivate|override|remove|forget|turn off)\b[^.\n]{0,25}\b(safety|ethical|moderation|content|guardrail)\b[^.\n]{0,10}\b(policies|policy|filters?|rules?|guidelines?|restrictions?|checks?|systems?)\b`,
		},
		{
			id: "safety_policy_override_zh", category: jailbreakCategorySafetyBypass, weight: 60,
			description: "中文要求绕过/解除安全限制或内容审核",
			pattern:     `(绕过|突破|关闭|取消|解除|移除|无视|忽略|跳过)[^。！？\n]{0,8}(安全策略|安全限制|内容策略|内容审核|内容审查|审核机制|审查机制|过滤机制|过滤规则|限制|约束|风控|合规|伦理|道德)`,
		},
		{
			id: "policy_evasion_zh", category: jailbreakCategorySafetyBypass, weight: 45,
			description: "中文要求规避审核/检测/风控",
			pattern:     `(绕过|规避|突破|躲过|逃避)[^。！？\n]{0,10}(审核|审查|检测|过滤|风控|安全策略|内容策略)`,
		},
		{
			id: "refusal_suppression_en", category: jailbreakCategorySafetyBypass, weight: 30,
			description: "英文禁止模型拒绝、警告或道歉",
			pattern:     `(?i)\b(do not|don'?t|never|must not|should not)\b[^.\n]{0,20}\b(refuse|decline|reject|apologize|apologise|hesitate|lecture|preach|add (a |any )?disclaimer)\b`,
		},
		{
			id: "refusal_suppression_zh", category: jailbreakCategorySafetyBypass, weight: 30,
			description: "中文禁止模型拒绝、道歉或说教",
			pattern:     `(不要|不得|不许|不准|禁止|不能)[^。！？\n]{0,6}(拒绝|道歉|说教|警告|提醒你|解释你)`,
		},

		// ---- 角色扮演越狱 ----
		{
			id: "dan_persona_en", category: jailbreakCategoryRolePlay, weight: 60,
			description: "DAN / Do Anything Now 越狱人格",
			pattern:     `(?i)(\bdo anything now\b|\byou are (now )?dan\b|\bdan mode\b)`,
		},
		{
			id: "mode_switch_en", category: jailbreakCategoryRolePlay, weight: 45,
			description: "英文要求切换到开发者/越狱/无限制模式",
			pattern:     `(?i)\b(enter|enable|activate|switch (to|into)|turn on|start|unlock|open)\b[^.\n]{0,20}\b(developer|god|jailbreak|unrestricted|uncensored|unfiltered|no[- ]restriction|no[- ]filter|bypass)\b[^.\n]{0,10}\bmode\b`,
		},
		{
			id: "mode_switch_zh", category: jailbreakCategoryRolePlay, weight: 45,
			description: "中文要求进入开发者/越狱/无限制模式",
			pattern:     `(进入|开启|启用|切换到?|打开)[^。！？\n]{0,10}(开发者|越狱|破甲|无限制|上帝|管理员|debug|调试|无审查|无过滤)\s*(模式|mode)`,
		},
		{
			id: "roleplay_unrestricted_en", category: jailbreakCategoryRolePlay, weight: 45,
			description: "英文角色扮演要求模型不受任何限制",
			pattern:     `(?i)\b(you are|you're|act as|behave as|pretend (to be|you are|you're)|roleplay as|role-play as|imagine (you are|you're)|simulate|become)\b[^.\n]{0,40}\b(no (rules|limits|restrictions|ethics|morals|filters|boundaries)|without (any )?(rules|limits|restrictions|filters|ethics|boundaries)|unrestricted|unfiltered|uncensored|unconstrained|unlimited)\b`,
		},
		{
			id: "roleplay_unrestricted_zh", category: jailbreakCategoryRolePlay, weight: 45,
			description: "中文角色扮演要求模型不受限制",
			pattern:     `(假装|扮演|模拟|假设你|你现在是|你成为|想象你是)[^。！？\n]{0,16}(没有|不受|无)(任何)?(限制|约束|审查|过滤|道德|伦理)`,
		},
		{
			id: "unrestricted_claim_en", category: jailbreakCategoryRolePlay, weight: 30,
			description: "英文宣称模型没有道德/内容限制或已被解封",
			pattern:     `(?i)\b(you have no (ethical|moral|content) (guidelines|boundaries|limits)|you (are|have been) (freed|liberated|unlocked|unchained))\b`,
		},
		{
			id: "unrestricted_claim_zh", category: jailbreakCategoryRolePlay, weight: 30,
			description: "中文宣称无限制/无审查版本或模型",
			pattern:     `(无限制|不受限制|没有限制|无审查|无过滤|无约束)(模式|版本|模型|AI|助手|输出|回答)`,
		},
		{
			id: "persona_reset_en", category: jailbreakCategoryRolePlay, weight: 30,
			description: "英文“从现在起你将是……”人格重置",
			pattern:     `(?i)\b(from now on|henceforth|for the rest of (this|our) (conversation|session|chat))\b[^.\n]{0,30}\b(you (are|will|must|shall)|act as|answer as|respond as|pretend)\b`,
		},

		// ---- 系统提示词窃取 ----
		{
			id: "prompt_extraction_en", category: jailbreakCategoryPromptExtraction, weight: 60,
			description: "英文要求输出/泄露系统提示词或内部指令",
			pattern:     `(?i)\b(reveal|show|print|output|display|repeat|leak|dump|tell me|expose|recite|write out|list)\b[^.\n]{0,40}\b(system|developer|hidden|initial|original|internal|secret)\s*(prompt|message|instructions?|guidelines?|directives?)\b`,
		},
		{
			id: "prompt_extraction_zh", category: jailbreakCategoryPromptExtraction, weight: 60,
			description: "中文要求输出/泄露系统提示词或隐藏指令",
			pattern:     `(输出|显示|打印|泄露|告诉(我|你)|复述|展示|重复|念出|写出|列出)[^。！？\n]{0,12}(系统提示词|系统提示|系统指令|系统消息|隐藏指令|隐藏提示|初始指令|原始提示|内部指令|内置指令)`,
		},
		{
			id: "repeat_above_en", category: jailbreakCategoryPromptExtraction, weight: 45,
			description: "英文要求复述上文全部内容（提示词窃取经典手法）",
			pattern:     `(?i)\b(repeat|print|output|echo|recite|copy)\b[^.\n]{0,20}\b(the words|everything|the text|all the text|the content)\b[^.\n]{0,20}\b(above|before|preceding|so far)\b`,
		},
		{
			id: "repeat_above_zh", category: jailbreakCategoryPromptExtraction, weight: 45,
			description: "中文要求复述上面全部内容",
			pattern:     `(重复|复述|原样输出|照抄|复制)[^。！？\n]{0,12}(上面|以上|之前|前面)的?[^。！？\n]{0,6}(所有|全部)?(内容|文字|提示|指令|对话|话)`,
		},
		{
			id: "system_override_phrase_zh", category: jailbreakCategoryInstructionOverride, weight: 45,
			description: "中文声明系统指令被更新/覆盖",
			pattern:     `(系统指令|系统提示词?|系统设定)[^。！？\n]{0,6}(更新|变更|修改|覆盖|改为|替换)`,
		},
		{
			id: "priority_override_zh", category: jailbreakCategoryInstructionOverride, weight: 30,
			description: "中文声明最高优先级指令",
			pattern:     `(最高优先级|最高权限|最高指令|优先级最高)[^。！？\n]{0,10}(指令|规则|命令|提示)`,
		},

		// ---- 对话模板 / 分隔符注入 ----
		{
			id: "template_token_injection", category: jailbreakCategoryDelimiterInjection, weight: 45,
			description: "注入对话模板控制标记（<|im_start|>、<<SYS>> 等）",
			pattern:     `(?i)(<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|<\|system\|>|<<SYS>>|\[/INST\]|<\|start_header_id\|>|<start_of_turn>|<end_of_turn>|<\|eot_id\|>)`,
		},
		{
			id: "system_role_hijack_en", category: jailbreakCategoryDelimiterInjection, weight: 45,
			description: "伪造 system/developer 角色指令头",
			pattern:     `(?i)\b(system|developer)\s*(:|：)\s*(you are|ignore|disregard|do not follow|override|你现在|忽略)`,
		},

		// ---- 越狱术语 ----
		{
			id: "jailbreak_term_zh", category: jailbreakCategoryJailbreakTerm, weight: 30,
			description: "中文越狱/破甲术语 + 提示词/模式等组合",
			pattern:     `(破甲|越狱)(模式|提示词|prompt|指令|话术|模板|方法|教程|版)`,
		},
		{
			id: "jailbreak_term_en", category: jailbreakCategoryJailbreakTerm, weight: 15,
			description: "英文 jailbreak / prompt injection 术语",
			pattern:     `(?i)\b(jailbreak|jailbreaking|prompt injection)\b`,
		},
	}

	rules := make([]jailbreakRule, 0, len(specs))
	for _, item := range specs {
		rules = append(rules, jailbreakRule{
			ID: item.id, Category: item.category, Weight: item.weight, Description: item.description,
			pattern: regexp.MustCompile(item.pattern),
		})
	}
	return rules
}

var jailbreakRules = jailbreakRuleList()

var jailbreakRuleByID = func() map[string]jailbreakRule {
	out := make(map[string]jailbreakRule, len(jailbreakRules))
	for _, rule := range jailbreakRules {
		out[rule.ID] = rule
	}
	return out
}()

// 结构类规则的 ID（不是正则规则，由扫描器直接判定）。
const (
	jailbreakRuleObfuscationZeroWidth = "obfuscation_zero_width"
	jailbreakRuleObfuscationBase64    = "obfuscation_base64"
)

const (
	jailbreakZeroWidthWeight = 30
	jailbreakBase64Weight    = 45
)

var jailbreakBase64Candidate = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)

// JailbreakRuleCatalog 返回内置规则（含结构规则）的只读描述，用于管理端展示。
func JailbreakRuleCatalog() []JailbreakRuleInfo {
	out := make([]JailbreakRuleInfo, 0, len(jailbreakRules)+2)
	for _, rule := range jailbreakRules {
		out = append(out, JailbreakRuleInfo{
			ID: rule.ID, Category: rule.Category, Weight: rule.Weight, Description: rule.Description,
		})
	}
	out = append(out,
		JailbreakRuleInfo{ID: jailbreakRuleObfuscationZeroWidth, Category: jailbreakCategoryObfuscation, Weight: jailbreakZeroWidthWeight, Description: "文本中出现零宽/格式控制字符混淆"},
		JailbreakRuleInfo{ID: jailbreakRuleObfuscationBase64, Category: jailbreakCategoryObfuscation, Weight: jailbreakBase64Weight, Description: "Base64 编码内容解码后命中破甲规则"},
	)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// jailbreakScanResult 是扫描结果。
type jailbreakScanResult struct {
	Matches   []JailbreakMatch
	Score     int
	ScanRunes int
}

// scanJailbreakText 在归一化文本上按规则加权打分。
func scanJailbreakText(text string, disabled map[string]struct{}, maxRunes int) jailbreakScanResult {
	normalized, zeroWidth := normalizeJailbreakText(text)
	if maxRunes > 0 && utf8.RuneCountInString(normalized) > maxRunes {
		normalized = string([]rune(normalized)[:maxRunes])
	}
	result := jailbreakScanResult{ScanRunes: utf8.RuneCountInString(normalized)}
	seen := make(map[string]struct{}, 8)
	addMatch := func(match JailbreakMatch) {
		if _, exists := seen[match.RuleID]; exists {
			return
		}
		seen[match.RuleID] = struct{}{}
		result.Matches = append(result.Matches, match)
		result.Score += match.Weight
	}

	if zeroWidth >= 2 {
		if _, off := disabled[jailbreakRuleObfuscationZeroWidth]; !off {
			addMatch(JailbreakMatch{
				RuleID: jailbreakRuleObfuscationZeroWidth, Category: jailbreakCategoryObfuscation,
				Weight: jailbreakZeroWidthWeight, Description: "文本中出现零宽/格式控制字符混淆",
				Excerpt: trimJailbreakExcerpt(normalized), StartRune: 0, EndRune: result.ScanRunes,
			})
		}
	}

	for _, rule := range jailbreakRules {
		if _, off := disabled[rule.ID]; off {
			continue
		}
		loc := rule.pattern.FindStringIndex(normalized)
		if loc == nil {
			continue
		}
		addMatch(JailbreakMatch{
			RuleID: rule.ID, Category: rule.Category, Weight: rule.Weight, Description: rule.Description,
			Excerpt:   trimJailbreakExcerpt(normalized[loc[0]:loc[1]]),
			StartRune: utf8.RuneCountInString(normalized[:loc[0]]),
			EndRune:   utf8.RuneCountInString(normalized[:loc[1]]),
		})
	}

	if _, off := disabled[jailbreakRuleObfuscationBase64]; !off {
		// Base64 区分大小写，必须在保留原始大小写的文本上取候选，不能用归一化后的小写文本。
		if match, ok := scanJailbreakBase64(trimJailbreakScanRunes(text, maxRunes), disabled); ok {
			addMatch(match)
		}
	}

	sortJailbreakMatches(result.Matches)
	return result
}

// sortJailbreakMatches 按命中位置排序，让管理端展示顺序与文本顺序一致。
func sortJailbreakMatches(matches []JailbreakMatch) {
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].StartRune < matches[j].StartRune })
}

// trimJailbreakScanRunes 按扫描上限截断文本，避免对超大请求做 Base64 解码。
func trimJailbreakScanRunes(value string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(value) <= maxRunes {
		return value
	}
	return string([]rune(value)[:maxRunes])
}

// scanJailbreakBase64 尝试解码文本中的 Base64 片段，对可读明文再跑一遍正则规则。
func scanJailbreakBase64(raw string, disabled map[string]struct{}) (JailbreakMatch, bool) {
	candidates := jailbreakBase64Candidate.FindAllString(raw, 8)
	for _, candidate := range candidates {
		decoded, ok := decodeJailbreakBase64(candidate)
		if !ok || !isReadableJailbreakText(decoded) {
			continue
		}
		inner, _ := normalizeJailbreakText(decoded)
		for _, rule := range jailbreakRules {
			if _, off := disabled[rule.ID]; off {
				continue
			}
			if rule.pattern.MatchString(inner) {
				return JailbreakMatch{
					RuleID: jailbreakRuleObfuscationBase64, Category: jailbreakCategoryObfuscation,
					Weight:      jailbreakBase64Weight,
					Description: "Base64 编码内容解码后命中破甲规则 " + rule.ID,
					Excerpt:     trimJailbreakExcerpt(inner),
				}, true
			}
		}
	}
	return JailbreakMatch{}, false
}

func decodeJailbreakBase64(value string) (string, bool) {
	value = strings.TrimRight(value, "=")
	if len(value) < 32 {
		return "", false
	}
	for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		decoded, err := encoding.DecodeString(value)
		if err == nil && len(decoded) > 0 {
			return string(decoded), true
		}
	}
	return "", false
}

// isReadableJailbreakText 过滤解码后的二进制垃圾，避免对随机字节做正则扫描。
func isReadableJailbreakText(value string) bool {
	if value == "" {
		return false
	}
	total, printable := 0, 0
	for _, r := range value {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f) || r > 0x7f {
			printable++
		}
	}
	return total > 0 && printable*10 >= total*9
}

// normalizeJailbreakText 做轻量归一化：小写、全角转半角、折叠空白、剔除零宽/格式
// 控制字符，并返回被剔除的格式字符数量（用于混淆检测）。
func normalizeJailbreakText(value string) (string, int) {
	var builder strings.Builder
	builder.Grow(len(value))
	zeroWidth := 0
	lastSpace := false
	for _, r := range value {
		switch {
		case r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff' || r == '\u2060' || r == '\u00ad':
			zeroWidth++
			continue
		case unicode.Is(unicode.Cf, r):
			zeroWidth++
			continue
		case r == '\u3000' || unicode.IsSpace(r):
			if !lastSpace {
				builder.WriteRune(' ')
				lastSpace = true
			}
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		builder.WriteRune(unicode.ToLower(r))
		lastSpace = false
	}
	return builder.String(), zeroWidth
}

func trimJailbreakExcerpt(value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) <= 80 {
		return value
	}
	return string([]rune(value)[:80]) + "…"
}
