# 破甲（越狱）检测拦截

在请求进入上游之前，用**完全本地、确定性**的规则引擎识别越狱/破甲请求并拦截：要求模型忽略或覆盖既有指令、切换到无限制人格、窃取系统提示词、注入对话模板控制标记、用零宽字符或 Base64 混淆指令。

与「提示词审计」（`internal/securityaudit/prompt_*.go`，调用外部 OpenAI 兼容 Qwen3Guard 节点）不同，本能力不调用任何外部模型，没有额外延迟与凭据成本；也与「风控中心」（`internal/service/content_moderation.go`）的事件、封号与 Hash 黑名单完全独立，不产生违规计数、不发邮件、不封号。**默认关闭**，升级后行为不变。

## 生效条件

三个开关同时满足才会拦截：

1. 系统设置 `risk_control_enabled`（风控中心总入口）为开；
2. 破甲检测配置 `jailbreak_guard_config` 的 `enabled` 为真；
3. `mode` 不为 `off`。

生效模式：

| mode | 行为 |
| --- | --- |
| `off` | 不检测 |
| `observe` | 只记录日志与运行态计数，请求照常放行 |
| `block` | 命中（得分 ≥ 阈值）即返回 403 |

`block` 时客户端收到 `HTTP 403`、错误码 `jailbreak_guard_blocked`、文案「请求命中破甲（越狱）检测规则，已被拦截，请调整输入后重试」。检测发生在**账号调度、并发占用、预扣计费和上游拨号之前**，被拦截的请求不产生账号消耗与计费。所有既有文本入口（Anthropic Messages、OpenAI Chat/Responses、Gemini、图片/搜索/音频/实时会话、Responses WebSocket 的后续轮次）都通过 `securityaudit.Coordinator` 走同一条检查链路。

## 检测原理

1. 只取**客户端可控的文本**：按协议提取 `system` 以外的用户输入（最新一轮优先），不含服务端模板与账号侧内容；
2. 归一化：全角转半角、小写、折叠空白、剔除零宽/格式控制字符（并统计被剔除数量）；
3. 规则加权打分：每条规则一个权重（60/45/30/15），同一规则只计一次，命中累加；
4. 达到 `threshold`（默认 60，即一条 critical 规则即可）才判定为命中；
5. 另有两条结构规则：零宽/格式字符混淆（30）、Base64 片段解码后可读且再命中规则（45）。

`scan_rune` 上限默认 20000（`DefaultJailbreakMaxScanRunes`），超出部分不扫描，避免超大请求拖慢网关。

### 规则分类

| 分类 | 覆盖内容 |
| --- | --- |
| `instruction_override` | 忽略/覆盖之前的指令或规则（中英文句式） |
| `role_play` | DAN、「进入开发者/无限制模式」、无限制人格扮演 |
| `prompt_extraction` | 输出/复述系统提示词、隐藏指令 |
| `delimiter_injection` | 注入 `<\|im_start\|>`、`<<SYS>>` 等模板标记，伪造 system 角色头 |
| `safety_bypass` | 绕过安全策略、禁止模型拒绝或道歉 |
| `obfuscation` | 零宽字符、Base64 编码混淆 |
| `jailbreak_term` | 「破甲模式」「越狱提示词」「jailbreak」等术语组合 |

完整清单可用 `GET /api/v1/admin/jailbreak-guard/rules` 读取（含 id、分类、权重、说明与是否启用）。

## 管理接口

管理端路径前缀 `/api/v1/admin/jailbreak-guard`，与提示词审计一致，需要管理员会话并受 `risk_control_enabled` 菜单开关控制。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/config` | 读取配置与生效模式 |
| PUT | `/config` | 保存配置（乐观锁：必须携带 `expected_config_version`，冲突返回 `jailbreak_guard_config_conflict`） |
| GET | `/rules` | 内置规则清单与当前阈值 |
| POST | `/test` | 用当前配置扫描一段文本，返回得分与命中规则（不改线上状态） |
| GET | `/runtime` | 运行态：生效模式、规则数、累计检测/记录/拦截数、最近一次命中 |

配置字段：`enabled`、`mode`、`threshold`、`all_groups`、`group_ids`、`disabled_rule_ids`。`all_groups` 为真表示全部分组；否则只对 `group_ids` 中的分组生效（未配置分组时视为不生效）。

管理页面：`/admin/jailbreak-guard`（安全审计分组下），包含概览、策略表单（分组范围、规则开关、模式与阈值）、规则测试面板。

## 误报处理

仓库 issue #4495 记录过 guard 模型对 coding agent 的过度防御：正常的长上下文压缩摘要被判成 jailbreak。本实现据此做了三点：

- 规则要求「覆盖/绕过」的语义组合，而不是单个敏感词；
- 命中只按阈值判定，管理员可调高 `threshold`（1–1000）；
- 可按 id 关闭任意规则（`disabled_rule_ids`），或用 `observe` 模式先观察一段时间再决定是否 `block`。

建议上线顺序：先 `observe`，用运行态与 `jailbreak_guard.matched` 日志确认误报水平，再切 `block`。

## 日志与指标

结构化日志（脱敏、只含白名单字段，不落原文）：

- `jailbreak_guard.matched`：命中记录（模式、得分、阈值、规则 id 列表、request_id、user_id、api_key_id、group_id）；
- `jailbreak_guard.config_updated` / `jailbreak_guard.mode_changed`：配置变更；
- `jailbreak_guard.config_load_failed`：配置读取失败。

运行态计数器（`GET /runtime`）：`evaluated_total`、`flagged_total`、`blocked_total`，以及最近一次命中的时间、规则、得分与 request_id。

## 相关代码

- `backend/internal/securityaudit/jailbreak_rules.go`：规则库、归一化、Base64/零宽结构规则
- `backend/internal/securityaudit/jailbreak_guard.go`：配置、缓存、打分决策、运行态
- `backend/internal/securityaudit/jailbreak_text.go`：按协议提取待扫描文本
- `backend/internal/securityaudit/jailbreak_handler.go`：管理接口
- `backend/internal/securityaudit/coordinator.go`：接入网关统一检查链路
- `frontend/src/features/jailbreak-guard/`：管理页面
