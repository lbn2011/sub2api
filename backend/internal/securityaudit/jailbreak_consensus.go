package securityaudit

import "strings"

// 第四档加固：多引擎投票与严格失败。
//
// 前三档各自是一个"引擎"：
//   - rule 引擎：本地正则规则得分（含第一档的混淆变体）；
//   - session 引擎：会话级累计风险；
//   - output 引擎：输出侧顺从标记与金丝雀。
//
// 单独任何一个引擎都有偏差：规则引擎会误伤（issue #4495 的过度防御就是这类），
// 会话引擎需要多轮才生效，输出引擎只在攻击成功后才有信号。投票把三者组合起来：
// 只有达到 MinEngines 个引擎同时认为命中，才真正拦截，从而同时压低误杀与绕过。
//
// 严格失败（FailClosed）是另一件事：默认情况下审计不可用就放行（fail-open），
// 这在安全上等于"把门锁拆了"。开启后，配置读取失败、存储不可用等异常会直接
// 拒绝请求。它把可用性问题转换成安全问题，因此默认关闭，由管理员显式承担。

// JailbreakEngineVote 是单个引擎的投票。
type JailbreakEngineVote struct {
	// Name 是引擎名：rule / session / output。
	Name string `json:"name"`
	// Hit 表示该引擎认为请求应被处置。
	Hit bool `json:"hit"`
	// Score 是该引擎给出的分数，用于展示与排查。
	Score int `json:"score"`
	// Detail 是简短说明（不含请求原文）。
	Detail string `json:"detail,omitempty"`
}

// JailbreakConsensus 是一次投票的汇总。
type JailbreakConsensus struct {
	Votes       []JailbreakEngineVote `json:"votes"`
	HitEngines  int                   `json:"hit_engines"`
	MinEngines  int                   `json:"min_engines"`
	Reached     bool                  `json:"reached"`
	FailClosed  bool                  `json:"fail_closed"`
	Unavailable bool                  `json:"unavailable"`
}

// jailbreakConsensusEngineNames 是参与投票的引擎名，顺序固定便于展示。
var jailbreakConsensusEngineNames = []string{"rule", "session", "output"}

// jailbreakConsensusEngineCount 返回可用引擎数量，用于校验 min_engines 上限。
func jailbreakConsensusEngineCount() int { return len(jailbreakConsensusEngineNames) }

// newJailbreakConsensus 汇总各引擎投票并判断是否达到处置条件。
//
// 未启用投票时退化为"任一引擎命中即处置"（与前三档各自的原有行为一致），
// 保证只开某一档时行为可预期。
func newJailbreakConsensus(votes []JailbreakEngineVote, config jailbreakConsensusConfig, unavailable bool) JailbreakConsensus {
	minEngines := config.MinEngines
	if minEngines < MinJailbreakConsensusMinEngines || minEngines > MaxJailbreakConsensusMinEngines {
		minEngines = DefaultJailbreakConsensusMinEngines
	}
	hit := 0
	for _, vote := range votes {
		if vote.Hit {
			hit++
		}
	}
	consensus := JailbreakConsensus{
		Votes: append([]JailbreakEngineVote(nil), votes...), HitEngines: hit,
		MinEngines: minEngines, FailClosed: config.FailClosed, Unavailable: unavailable,
	}
	if !config.Enabled {
		// 未启用投票：任一引擎命中即处置，门槛退化为 1。
		consensus.MinEngines = 1
		consensus.Reached = hit > 0
		return consensus
	}
	consensus.Reached = hit >= minEngines
	return consensus
}

// jailbreakConsensusBlocked 判断最终是否应当拦截。
//
// 两个条件满足其一：
//   - 投票达到门槛；
//   - 严格失败模式下审计不可用（此时无法判断，按最保守处置）。
func jailbreakConsensusBlocked(consensus JailbreakConsensus) bool {
	if consensus.Unavailable {
		return consensus.FailClosed
	}
	return consensus.Reached
}

// jailbreakConsensusSummary 生成不含原文的简短描述，用于日志。
func jailbreakConsensusSummary(consensus JailbreakConsensus) string {
	if len(consensus.Votes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(consensus.Votes))
	for _, vote := range consensus.Votes {
		mark := "0"
		if vote.Hit {
			mark = "1"
		}
		parts = append(parts, vote.Name+"="+mark)
	}
	return strings.Join(parts, ",")
}
