package securityaudit

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

type LegacyEngine interface {
	Check(ctx context.Context, req Request) (*LegacyDecision, error)
}

// JailbreakEngine 是本地防破甲检测引擎。Evaluate 返回 nil 表示未命中或未启用。
type JailbreakEngine interface {
	Evaluate(ctx context.Context, req Request) *JailbreakVerdict
}

type PromptEngine interface {
	EffectiveMode() Mode
	// Enqueue borrows req read-only for this call; implementations must copy
	// any request memory retained after returning.
	Enqueue(ctx context.Context, req Request) error
	Evaluate(ctx context.Context, req Request) (*PromptDecision, error)
}

type Coordinator struct {
	legacy    LegacyEngine
	prompt    PromptEngine
	jailbreak JailbreakEngine
}

func NewCoordinator(legacy LegacyEngine, prompt PromptEngine) *Coordinator {
	return &Coordinator{legacy: legacy, prompt: prompt}
}

// NewCoordinatorWithJailbreak 在协调器中接入本地防破甲检测。
func NewCoordinatorWithJailbreak(legacy LegacyEngine, prompt PromptEngine, jailbreak JailbreakEngine) *Coordinator {
	return &Coordinator{legacy: legacy, prompt: prompt, jailbreak: jailbreak}
}

func (c *Coordinator) Check(ctx context.Context, req Request) Decision {
	if c == nil {
		return allowDecision(nil, nil)
	}
	// 破甲检测先于账号调度和计费；基础规则为本地检测，显式启用语义
	// 引擎时还会同步调用配置的嵌入端点，再进入原有内容审核与提示词审计链路。
	verdict := c.checkJailbreak(ctx, req)
	if verdict != nil && verdict.Kind == DecisionBlock {
		errorCode := ErrorCodeJailbreakBlocked
		clientMessage := JailbreakGuardBlockMessage
		if verdict.FailClosed {
			// 严格失败：不是命中规则，而是审计不可用时按最保守处置。
			errorCode = ErrorCodeJailbreakFailClosed
			clientMessage = JailbreakGuardFailClosedMessage
		}
		return Decision{
			Kind: DecisionBlock, HTTPStatus: http.StatusForbidden, ErrorCode: errorCode,
			ClientMessage: clientMessage, Jailbreak: verdict, AllowNextStage: false,
		}
	}
	decision := c.checkPromptAudit(ctx, req)
	if verdict != nil {
		decision.Jailbreak = verdict
	}
	return decision
}

// JailbreakOutputEngine 是本地防破甲检测的输出侧能力。
//
// 第三档只在响应返回后执行，因此与输入侧分开：输出侧未启用时 OutputEnabled
// 返回 false，调用方应完全跳过响应包装，保证默认关闭时零开销。
type JailbreakOutputEngine interface {
	OutputEnabled() bool
	EvaluateOutput(ctx context.Context, req Request, responseText string) *JailbreakVerdict
}

func (c *Coordinator) jailbreakOutput() JailbreakOutputEngine {
	if c == nil || c.jailbreak == nil {
		return nil
	}
	engine, _ := c.jailbreak.(JailbreakOutputEngine)
	return engine
}

// OutputEnabled 报告输出侧检测当前是否生效。
func (c *Coordinator) OutputEnabled() bool {
	engine := c.jailbreakOutput()
	return engine != nil && engine.OutputEnabled()
}

// EvaluateOutput 对一次响应文本执行输出侧检测，返回 nil 表示未命中或未启用。
func (c *Coordinator) EvaluateOutput(ctx context.Context, req Request, responseText string) *JailbreakVerdict {
	engine := c.jailbreakOutput()
	if engine == nil {
		return nil
	}
	return engine.EvaluateOutput(ctx, req, responseText)
}

func (c *Coordinator) checkJailbreak(ctx context.Context, req Request) *JailbreakVerdict {
	if c.jailbreak == nil {
		return nil
	}
	return c.jailbreak.Evaluate(ctx, req)
}

func (c *Coordinator) checkPromptAudit(ctx context.Context, req Request) Decision {
	mode := ModeOff
	if c.prompt != nil {
		mode = c.prompt.EffectiveMode()
	}
	switch mode {
	case ModeAsync:
		// Enqueue is deliberately best-effort. The implementation owns a bounded
		// context and copies request memory before it can outlive the Handler.
		_ = c.prompt.Enqueue(ctx, req)
		legacy, _ := c.checkLegacy(ctx, req)
		return prioritize(legacy, nil)
	case ModeBlocking:
		return c.checkBlocking(ctx, req)
	default:
		legacy, _ := c.checkLegacy(ctx, req)
		return prioritize(legacy, nil)
	}
}

func (c *Coordinator) checkBlocking(ctx context.Context, req Request) Decision {
	var wg sync.WaitGroup
	wg.Add(2)
	var legacy *LegacyDecision
	var prompt *PromptDecision
	go func() {
		defer wg.Done()
		legacy, _ = c.checkLegacy(ctx, req)
	}()
	go func() {
		defer wg.Done()
		if c.prompt == nil {
			prompt = unavailablePromptDecision(ErrorCodeUnavailable)
			return
		}
		result, err := c.prompt.Evaluate(ctx, req.Clone())
		if err != nil {
			var guardErr *GuardError
			if errors.As(err, &guardErr) && guardErr.Code == ErrorCodeInvalidResponse {
				prompt = unavailablePromptDecision(ErrorCodeInvalidResponse)
				return
			}
			prompt = unavailablePromptDecision(ErrorCodeUnavailable)
			return
		}
		if result == nil {
			prompt = unavailablePromptDecision(ErrorCodeUnavailable)
			return
		}
		prompt = result
	}()
	wg.Wait()
	return prioritize(legacy, prompt)
}

func (c *Coordinator) checkLegacy(ctx context.Context, req Request) (*LegacyDecision, error) {
	if c.legacy == nil || req.SkipLegacy {
		return nil, nil
	}
	return c.legacy.Check(ctx, req)
}

func prioritize(legacy *LegacyDecision, prompt *PromptDecision) Decision {
	if legacy != nil && legacy.Blocked {
		status := legacy.StatusCode
		if status < 400 || status > 599 {
			status = http.StatusForbidden
		}
		code := legacy.ErrorCode
		if code == "" {
			code = "content_policy_violation"
		}
		return Decision{
			Kind: DecisionBlock, HTTPStatus: status, ErrorCode: code, ClientMessage: legacy.Message,
			Legacy: legacy, Prompt: prompt, AllowNextStage: false,
		}
	}
	if prompt == nil {
		return allowDecision(legacy, nil)
	}
	switch prompt.Kind {
	case DecisionBlock:
		return Decision{Kind: DecisionBlock, HTTPStatus: http.StatusForbidden, ErrorCode: ErrorCodeBlocked,
			ClientMessage: "提示词安全审计拒绝了该请求，请调整输入后重试", Legacy: legacy, Prompt: prompt}
	case DecisionInvalid:
		return Decision{Kind: DecisionInvalid, HTTPStatus: http.StatusServiceUnavailable, ErrorCode: ErrorCodeInvalidResponse,
			ClientMessage: "提示词安全审计暂时不可用，请稍后重试", Legacy: legacy, Prompt: prompt}
	case DecisionUnavailable:
		return Decision{Kind: DecisionUnavailable, HTTPStatus: http.StatusServiceUnavailable, ErrorCode: ErrorCodeUnavailable,
			ClientMessage: "提示词安全审计暂时不可用，请稍后重试", Legacy: legacy, Prompt: prompt}
	case DecisionFlag:
		return Decision{Kind: DecisionFlag, HTTPStatus: http.StatusOK, Legacy: legacy, Prompt: prompt, AllowNextStage: true}
	default:
		return allowDecision(legacy, prompt)
	}
}

func allowDecision(legacy *LegacyDecision, prompt *PromptDecision) Decision {
	return Decision{Kind: DecisionAllow, HTTPStatus: http.StatusOK, Legacy: legacy, Prompt: prompt, AllowNextStage: true}
}

func unavailablePromptDecision(code string) *PromptDecision {
	kind := DecisionUnavailable
	if code == ErrorCodeInvalidResponse {
		kind = DecisionInvalid
	}
	return &PromptDecision{Kind: kind, ErrorCode: code, AllowNextStage: false}
}
