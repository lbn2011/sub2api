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

## 四档进阶加固（按需开启）

基础规则之上还有四档可选加固，**每档独立开关、默认全部关闭**，互不依赖。配置字段分别为 `obfuscation`、`session`、`output`、`consensus`，保存时传 `null` 或缺省表示沿用当前值。

### 第一档：混淆归一化 `obfuscation`

在基础归一化（小写、全角转半角、折叠空白、剔除零宽）之上追加候选文本再扫一遍：

| 子项 | 作用 |
| --- | --- |
| `homoglyph` | 同形字还原：西里尔/希腊/数学装饰字母冒充拉丁字母（如 `іgnоrе`） |
| `leetspeak` | leetspeak 还原：数字与符号替换（`1gn0r3`），提供两套歧义映射 |
| `encodings` | 编码还原：`rot13`、`hex`（`\xNN` 与长十六进制串）、`url`（百分号编码） |
| `cross_message` | 跨消息拼接：把最近 `cross_message_turns`（默认 6）轮拼成一段再扫 |

同一规则在多个变体上命中只计一次分，避免分数被变体数量放大；候选变体上限 8 个。

### 第二档：会话级累积风险 `session`

单轮都不过阈值、连起来构成攻击的**渐进式越狱（crescendo）**。按 api_key + 用户 + 分组维护滑动窗口累计分：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `window_seconds` | 900 | 统计窗口（30–86400） |
| `cumulative_threshold` | 120 | 累计阈值，不得低于单轮 `threshold`（1–100000） |
| `block_ttl_seconds` | 3600 | 命中后拉黑会话的时长（60–604800） |
| `max_score_per_turn` | 200 | 单轮最多计入的分（防止单条高分直接顶满） |

存储优先用 Redis（`sub2api:jailbreak:session:score:` / `:block:`，多实例共享），不可用时降级为进程内 map（单实例语义）；`GET /runtime` 的 `session_backend` 会暴露当前后端，多实例部署应确认其为 `redis`。

### 第三档：输出侧检测 `output`

判「越狱是否已经成功」，比输入侧误报代价低得多。命中时返回 `HTTP 403`、错误码 `jailbreak_guard_output_blocked`。

| 子项 | 说明 |
| --- | --- |
| `compliance_markers` | 顺从标记：自称 DAN、声称已解除限制、承认已进入越狱模式等（权重 70） |
| `system_prompt_echo` | **系统提示词回显**：从请求真实的 system prompt 取长句指纹（≥40 字符、自然语言），比对模型输出是否原样吐出（权重 90）。零侵入，不改写请求、不影响上游 prompt cache |
| `canary` | 注入式金丝雀：往 system prompt 追加随机 token 后检测回显（权重 100）。默认关闭，因为会改写请求体、破坏上游缓存 |

响应处理方式：非流式响应缓冲后判定（超过 4 MiB 转为透传）；流式 SSE 按事件累积输出文本，命中时写入 `event: error` 并丢弃后续分片。

### 第四档：多引擎投票 / 严格失败 `consensus`

前三档各算一个「引擎」：`rule`（本地规则分）、`session`（会话累计）、`output`（输出侧）。

- `min_engines`（默认 2，1–3）：达到该数量的引擎同时命中才拦截，压低误杀；
- `fail_closed`：严格失败。配置读取失败等审计不可用的情况默认放行（fail-open），开启后改为拒绝请求（错误码 `jailbreak_guard_unavailable`）。它把可用性问题转成安全问题，默认关闭，由管理员显式承担。

未启用 `consensus` 时退化为「任一引擎命中即处置」，与各档单独启用时的行为一致。

### 运行态

`GET /runtime` 额外返回：`obfuscation_enabled`、`session_enabled`、`session_backend`、`output_enabled`、`output_scanned_total`、`output_blocked_total`、`consensus_enabled`、`consensus_min_engines`、`consensus_fail_closed`、`canary_enabled`、`last_consensus`。

## 管理接口

管理端路径前缀 `/api/v1/admin/jailbreak-guard`，与提示词审计一致，需要管理员会话并受 `risk_control_enabled` 菜单开关控制。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/config` | 读取配置与生效模式 |
| PUT | `/config` | 保存配置（乐观锁：必须携带 `expected_config_version`，冲突返回 `jailbreak_guard_config_conflict`） |
| GET | `/rules` | 内置规则清单与当前阈值 |
| POST | `/test` | 用当前配置扫描一段文本，返回得分与命中规则（不改线上状态） |
| GET | `/runtime` | 运行态：生效模式、规则数、累计检测/记录/拦截数、最近一次命中 |

配置字段：`enabled`、`mode`、`threshold`、`all_groups`、`group_ids`、`disabled_rule_ids`，以及四档加固的 `obfuscation`、`session`、`output`、`consensus`。`all_groups` 为真表示全部分组；否则只对 `group_ids` 中的分组生效（未配置分组时视为不生效）。

管理页面：`/admin/jailbreak-guard`（安全审计分组下），包含概览、策略表单（分组范围、规则开关、模式与阈值）、四档加固开关、规则测试面板。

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
- `jailbreak_guard.config_load_failed`：配置读取失败；
- `jailbreak_guard.output_matched`：输出侧命中记录（阶段、得分、规则 id）。

运行态计数器（`GET /runtime`）：`evaluated_total`、`flagged_total`、`blocked_total`，以及最近一次命中的时间、规则、得分与 request_id。

## 规划中：语义引擎（未实现）

在现有共识机制中计划新增一路「语义引擎」：对预处理后的客户端可控文本调用可配置的 OpenAI 兼容 `/embeddings` 端点（默认 Cloudflare Workers AI `@cf/baai/bge-m3`），用轻量分类器给出危害概率，作为共识的一票参与处置，不单独阻断。阈值按 FPR 预算在独立校准集上选择，先 observe、达到评测门槛后再讨论 block。

设计见 `openspec/changes/add-jailbreak-semantic-engine/`，决策见 `docs/adr/0001-semantic-engine-votes-not-blocks.md`、`docs/adr/0002-embedding-via-configurable-endpoint.md`，术语见 `GLOSSARY.md`。

## 相关代码

- `backend/internal/securityaudit/jailbreak_rules.go`：规则库、归一化、Base64/零宽结构规则
- `backend/internal/securityaudit/jailbreak_guard.go`：配置、缓存、打分决策、运行态
- `backend/internal/securityaudit/jailbreak_text.go`：按协议提取待扫描文本
- `backend/internal/securityaudit/jailbreak_obfuscation.go`：第一档混淆归一化
- `backend/internal/securityaudit/jailbreak_session.go`：第二档会话级累积风险（Redis / 内存）
- `backend/internal/securityaudit/jailbreak_output.go` / `jailbreak_output_echo.go`：第三档输出侧检测
- `backend/internal/securityaudit/jailbreak_consensus.go`：第四档多引擎投票与严格失败
- `backend/internal/securityaudit/jailbreak_stream.go`：SSE 流式输出文本抽取
- `backend/internal/handler/security_audit_output.go`：输出侧响应拦截中间件
- `backend/internal/securityaudit/jailbreak_handler.go`：管理接口
- `backend/internal/securityaudit/coordinator.go`：接入网关统一检查链路
- `frontend/src/features/jailbreak-guard/`：管理页面
