package securityaudit

import (
	"fmt"
	"strings"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// JailbreakEngineVote records detection separately from decision eligibility.
// An observation-only or unavailable vote is visible but cannot count.
type JailbreakEngineVote struct {
	Name        string `json:"name"`
	Hit         bool   `json:"hit"`
	Score       int    `json:"score"`
	Detail      string `json:"detail,omitempty"`
	ObserveOnly bool   `json:"observe_only,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
}

type JailbreakConsensus struct {
	Votes       []JailbreakEngineVote `json:"votes"`
	HitEngines  int                   `json:"hit_engines"`
	MinEngines  int                   `json:"min_engines"`
	Reached     bool                  `json:"reached"`
	FailClosed  bool                  `json:"fail_closed"`
	Unavailable bool                  `json:"unavailable"`
}

// These names span input/output stages; they are not all present in every call.
var jailbreakConsensusEngineNames = []string{"rule", "session", "output", "semantic"}

func jailbreakConsensusEngineCount() int { return len(jailbreakConsensusEngineNames) }

// Count reachable input votes, not the cross-stage engine registry. Existing
// stored configurations are never silently clamped; this gate applies on save.
func (g *JailbreakGuard) validateInputConsensusReachability(config jailbreakStorageConfig) error {
	if !config.Consensus.Enabled {
		return nil
	}
	available := 1 // rule is the always-present input engine
	if config.Session.Enabled {
		available++
	}
	if config.Semantic.Enabled && !g.semanticObserveOnly() {
		available++
	}
	if config.Consensus.MinEngines > available {
		return infraerrors.BadRequest("jailbreak_guard_consensus_unreachable",
			fmt.Sprintf("输入侧共识门槛 %d 不可达：当前最多 %d 票（规则 / 已开启会话 / 获批语义）；输出侧不计入输入共识，pilot 只观察。请调整门槛或启用可参与的引擎，现有配置未修改", config.Consensus.MinEngines, available))
	}
	return nil
}

// Legacy engines retain their any-hit behavior when consensus is disabled.
// Semantic detection can never be the only deciding engine, including when
// consensus is disabled or explicitly configured with a threshold of one.
func newJailbreakConsensus(votes []JailbreakEngineVote, config jailbreakConsensusConfig, unavailable bool) JailbreakConsensus {
	minEngines := config.MinEngines
	if minEngines < MinJailbreakConsensusMinEngines || minEngines > MaxJailbreakConsensusMinEngines {
		minEngines = DefaultJailbreakConsensusMinEngines
	}
	hit := 0
	semanticHit := false
	for _, vote := range votes {
		if !vote.Hit || vote.ObserveOnly || vote.Unavailable {
			continue
		}
		if vote.Name == jailbreakSemanticEngineName {
			semanticHit = true
			continue
		}
		hit++
	}
	if semanticHit && config.Enabled && minEngines >= 2 && hit > 0 {
		hit++
	}
	consensus := JailbreakConsensus{
		Votes: append([]JailbreakEngineVote(nil), votes...), HitEngines: hit,
		MinEngines: minEngines, FailClosed: config.FailClosed, Unavailable: unavailable,
	}
	if !config.Enabled {
		consensus.MinEngines = 1
		consensus.Reached = hit > 0
		return consensus
	}
	consensus.Reached = hit >= minEngines
	return consensus
}

func jailbreakConsensusBlocked(consensus JailbreakConsensus) bool {
	// An unavailable independent engine must not erase an already reached
	// decision. Fail-open means ignore that failure, not ignore other votes.
	return consensus.Reached || (consensus.Unavailable && consensus.FailClosed)
}

func jailbreakConsensusSummary(consensus JailbreakConsensus) string {
	parts := make([]string, 0, len(consensus.Votes))
	for _, vote := range consensus.Votes {
		mark := "0"
		if vote.Unavailable {
			mark = "unavailable"
		} else if vote.Hit {
			mark = "1"
		}
		if vote.ObserveOnly {
			mark += "(observe)"
		}
		parts = append(parts, vote.Name+"="+mark)
	}
	return strings.Join(parts, ",")
}
