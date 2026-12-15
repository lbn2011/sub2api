package securityaudit

import (
	"context"
	"strings"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/gin-gonic/gin"
)

// JailbreakAdminService 是破甲检测管理端依赖的服务能力。
type JailbreakAdminService interface {
	GetConfig(ctx context.Context) (JailbreakGuardConfig, error)
	SaveConfig(ctx context.Context, req UpdateJailbreakGuardConfigRequest, actorID int64) (JailbreakGuardConfig, error)
	Test(ctx context.Context, text string) JailbreakTestResult
	Runtime(ctx context.Context) JailbreakGuardRuntime
}

// JailbreakAdminHandler 提供破甲检测的管理 API。
type JailbreakAdminHandler struct{ service JailbreakAdminService }

func NewJailbreakAdminHandler(service JailbreakAdminService) *JailbreakAdminHandler {
	return &JailbreakAdminHandler{service: service}
}

func (h *JailbreakAdminHandler) GetConfig(c *gin.Context) {
	config, err := h.service.GetConfig(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, config)
}

func (h *JailbreakAdminHandler) UpdateConfig(c *gin.Context) {
	var request UpdateJailbreakGuardConfigRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		setJailbreakAdminAudit(c, "failed", "jailbreak_guard_invalid_config_request", nil)
		response.ErrorFrom(c, infraerrors.BadRequest("jailbreak_guard_invalid_config_request", "破甲检测配置请求无效"))
		return
	}
	config, err := h.service.SaveConfig(c.Request.Context(), request, adminID(c))
	if err != nil {
		setJailbreakAdminAudit(c, "failed", infraerrors.Reason(err), jailbreakConfigAuditFields(request))
		response.ErrorFrom(c, err)
		return
	}
	setJailbreakAdminAudit(c, "success", "", jailbreakConfigAuditFields(request))
	response.Success(c, config)
}

func (h *JailbreakAdminHandler) ListRules(c *gin.Context) {
	config, err := h.service.GetConfig(c.Request.Context())
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	disabled := make(map[string]struct{}, len(config.DisabledRuleIDs))
	for _, id := range config.DisabledRuleIDs {
		disabled[id] = struct{}{}
	}
	rules := JailbreakRuleCatalog()
	for i := range rules {
		_, off := disabled[rules[i].ID]
		rules[i].Enabled = !off
	}
	response.Success(c, gin.H{"rules": rules, "threshold": config.Threshold})
}

func (h *JailbreakAdminHandler) Test(c *gin.Context) {
	var request JailbreakTestRequest
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Text) == "" {
		response.ErrorFrom(c, infraerrors.BadRequest("jailbreak_guard_invalid_test_request", "请提供要测试的文本"))
		return
	}
	response.Success(c, h.service.Test(c.Request.Context(), request.Text))
}

func (h *JailbreakAdminHandler) GetRuntime(c *gin.Context) {
	response.Success(c, h.service.Runtime(c.Request.Context()))
}

func setJailbreakAdminAudit(c *gin.Context, result, errorCode string, fields map[string]any) {
	details := make(map[string]any, len(fields)+2)
	details["result"] = result
	if strings.TrimSpace(errorCode) != "" {
		details["error_code"] = errorCode
	}
	for key, value := range fields {
		details[key] = value
	}
	middleware.SetAuditExtra(c, details)
}

func jailbreakConfigAuditFields(request UpdateJailbreakGuardConfigRequest) map[string]any {
	return map[string]any{
		"enabled": request.Enabled, "mode": request.Mode, "threshold": request.Threshold,
		"all_groups": request.AllGroups, "group_count": len(request.GroupIDs),
		"disabled_rule_count": len(request.DisabledRuleIDs),
		"config_version":      request.ExpectedConfigVersion,
	}
}
