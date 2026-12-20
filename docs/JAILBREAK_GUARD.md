# 破甲（越狱）检测拦截

在请求进入上游之前，用**本地、确定性**的基础规则引擎识别越狱/破甲请求并拦截：要求模型忽略或覆盖既有指令、切换到无限制人格、窃取系统提示词、注入对话模板控制标记、用零宽字符或 Base64 混淆指令。

与「提示词审计」（`internal/securityaudit/prompt_*.go`，调用外部 OpenAI 兼容 Qwen3Guard 节点）不同，基础规则不调用外部模型；另有默认关闭的实验性语义引擎，显式开启后会同步调用管理员配置的嵌入端点，产生网络延迟与可能的服务费用；也与「风控中心」（`internal/service/content_moderation.go`）的事件、封号与 Hash 黑名单完全独立，不产生违规计数、不发邮件、不封号。**默认关闭**，升级后行为不变。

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

- `min_engines`（默认 2，1–4）：达到该数量的引擎同时命中才拦截，压低误杀；
- `fail_closed`：严格失败。配置读取失败等审计不可用的情况默认放行（fail-open），开启后改为拒绝请求（错误码 `jailbreak_guard_unavailable`）。它把可用性问题转成安全问题，默认关闭，由管理员显式承担。

未启用 `consensus` 时，既有 rule / session / output 引擎仍按「任一引擎命中即处置」。**语义引擎不适用这一退化规则**：未开启共识或 `min_engines=1` 时只观察，绝不能独立触发阻断。引擎名单跨输入与输出阶段，不代表四票能在同一次判定中同时出现。保存时会按实际可参与的输入引擎校验：规则固定一票，已开启会话可多一票，已开启且经发布批准的 semantic 可再多一票，输出引擎不计入。当前 pilot 不计票，因此现版输入侧上限最多为 2。启用共识且门槛不可达时返回 `jailbreak_guard_consensus_unreachable`（HTTP 400），配置版本和已存配置不变；不会悄悄调低门槛，也不会在启动时改写旧配置。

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

配置字段：`enabled`、`mode`、`threshold`、`all_groups`、`group_ids`、`disabled_rule_ids`，以及四档加固的 `obfuscation`、`session`、`output`、`consensus` 与实验性 `semantic`。`all_groups` 为真表示全部分组；否则只对 `group_ids` 中的分组生效（未配置分组时视为不生效）。

管理页面：`/admin/jailbreak-guard`（安全审计分组下），包含概览、策略表单（分组范围、规则开关、模式与阈值）、四档加固开关、语义端点配置与语义运行态、规则和语义测试面板。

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

## 实验性语义引擎（默认关闭，仅观察）

**当前状态是开发中的观察版，不是阻断上线批准。** 内嵌逻辑回归 pilot 在评测集上 FPR **16.1%**、recall **82.8%**，没有达到 FPR ≤ 2%、recall ≥ 90% 的门槛；生产硬件 batch=1 的 P99 ≤ 150ms 也未验收。完整离线结果见 [pilot 报告](../tools/jailbreak-semantic/reports/report.md)，不能用 Cloudflare 的批量摊销延迟或一次 Ollama 冒烟替代生产 P99。

`observe_only` 是根据发布资格与共识策略计算的只读状态，不是管理端开关；模型未获批、共识关闭或门槛为 1 时均为 true。当前产物没有 `blocking_approved` 批准标记（缺省按 false 处理），所以即使破甲总模式是 `block`，语义命中和语义端点错误也**不会改变既有规则/会话处置**；`fail_closed` 也不能把 pilot 的端点故障变成阻断。只有未来经过独立评测、部署环境验收和明确发布批准的产物，才可能在已启用且 `min_engines≥2` 的共识中与其他引擎共同投票；仍不能单独阻断。调高阈值或在请求中提交 `observe_only=false` 都不能绕过此边界。

### 配置与数据外发

| semantic 字段 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | false | 显式开启推理；还需破甲总开关、风控总开关与分组范围生效 |
| `base_url` | 空 | 完整 OpenAI 兼容 API 根路径，客户端直接追加 `/embeddings`，不自动补 `/v1` |
| `model` | `@cf/baai/bge-m3` | 必须与分类器训练模型一致；允许 `bge-m3` / `bge-m3:latest` / `BAAI/bge-m3` 别名；相同维度不等于兼容 |
| `timeout_ms` | 3000 | 100–30000ms，包含网络请求与响应读取的取消期限 |
| `threshold` | 0.553527 | 0.01–0.99；概率阈值，与整数规则阈值不同；pilot 校准 FPR 不代表真实/评测 FPR |
| `api_key` | 不回显 | 仅更新时接收明文，空/未填保留旧值 |
| `clear_api_key` | false | 显式清除凭据，与新 `api_key` 互斥 |
| `has_api_key` | false | 只读公开状态；明文与密文都不从管理接口返回 |
| `observe_only` | true | 只读发布资格，管理员不能覆写 |

保存新凭据前必须配置固定 `TOTP_ENCRYPTION_KEY`，复用 `SecretEncryptor` 加密后落库，避免进程重启后无法解密。已有凭据不可解密时直接报告 unavailable，**不退化为匿名请求**。未提交 `semantic`（或为 null）时保留全部语义配置；显式提交该对象时替换其普通字段、保留旧密文，除非清除/更新 key。保存仍受 `expected_config_version` 乐观锁保护。

端点示例（均由管理员手动配置，不自动探测）：

- Cloudflare Workers AI：`https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1`，模型 `@cf/baai/bge-m3`。
- 本机 Ollama：`http://127.0.0.1:11434/v1`，模型 `bge-m3`。必须是网关进程能访问的地址；不同实现、量化与模型版本仍需重新验证概率/阈值，不能仅凭 1024 维视为已验收。

开启后，**最新一轮客户端可控文本**会先限长、归一化并追加可读 Base64 解码候选（总计最多 20000 Unicode 字符），以单条 `input` 发送至该端点；不发送整个请求体或服务端模板、不添加 `query:` 前缀、不做线上 embedding 缓存。观察模式同样同步调用并可能产生费用。基础规则扫描仍保持原有逐轮行为，不能把两者的覆盖范围混淆。

管理员可显式配置私网或 loopback 端点，因此必须信任该目的地；URL 不允许 userinfo、query 或 fragment。语义客户端不继承环境代理，不跟随重定向，响应读取上限 8MiB。生产运维应限制可配置目标与网络出口，不应把这些约束误解为通用 SSRF 过滤器。

### 测试面板与运行态

`POST /test` 在保存后的 `semantic.enabled=true` 时调用当前端点，即使线上总模式为 off，也可供管理员预检；这是显式管理操作。它返回独立的 `semantic` 对象：`enabled`、`hit`、`score`（0–1）、`threshold`、`unavailable`、`observe_only`、稳定 `detail`。总 `latency_ms` 包含嵌入调用；overall `action` 仍是规则测试结果，不模拟会话累积，也不代表完整线上共识。测试不修改线上计数、会话或最近命中状态。

`GET /runtime` 增加 `semantic_enabled`、`semantic_observe_only`、`semantic_model`、`semantic_model_version`、`semantic_threshold`、`semantic_scored_total`、`semantic_hit_total`、`semantic_unavailable_total`、`semantic_last_score`。`scored_total` 是推理尝试数（含不可用）；`hit_total` 只含成功打分后过阈值的次数；最近分数是进程内最后一个成功样本，0 也是有效值，不可用不会覆盖它。计数会在进程重启时清零。语义日志事件 `jailbreak_guard.semantic_evaluated` 仅保存白名单分数/阈值/命中/不可用/只观察标记、耗时与 request_id，不包含文本、向量、密钥、端点响应正文。

默认关闭或破甲总模式 off 时不会在请求主链路发起嵌入调用；观察版也不会自行部署或修改现有管理员配置。启用观察本身涉及文本外发，应先完成数据合规确认，再由管理员手动开启。

设计见 [设计文档](../openspec/changes/add-jailbreak-semantic-engine/design.md)，决策见 [仅共识一票](adr/0001-semantic-engine-votes-not-blocks.md)、[可配置嵌入端点](adr/0002-embedding-via-configurable-endpoint.md)，术语见 [词汇表](../GLOSSARY.md)。验证记录见 [开发验证记录](testing/2026-12-21-semantic-validation.md)，其中“未运行”不能视为通过。

## 相关代码

- `backend/internal/securityaudit/jailbreak_rules.go`：规则库、归一化、Base64/零宽结构规则
- `backend/internal/securityaudit/jailbreak_guard.go`：配置、缓存、打分决策、运行态
- `backend/internal/securityaudit/jailbreak_text.go`：按协议提取待扫描文本
- `backend/internal/securityaudit/jailbreak_obfuscation.go`：第一档混淆归一化
- `backend/internal/securityaudit/jailbreak_session.go`：第二档会话级累积风险（Redis / 内存）
- `backend/internal/securityaudit/jailbreak_output.go` / `jailbreak_output_echo.go`：第三档输出侧检测
- `backend/internal/securityaudit/jailbreak_consensus.go`：第四档多引擎投票与严格失败
- `backend/internal/securityaudit/jailbreak_semantic.go` / `jailbreak_semantic_model.go`：嵌入客户端、观察资格与逻辑回归打分
- `backend/internal/securityaudit/jailbreak_semantic_test.go`：语义接缝与异常回归测试
- `backend/internal/securityaudit/jailbreak_stream.go`：SSE 流式输出文本抽取
- `backend/internal/handler/security_audit_output.go`：输出侧响应拦截中间件
- `backend/internal/securityaudit/jailbreak_handler.go`：管理接口
- `backend/internal/securityaudit/coordinator.go`：接入网关统一检查链路
- `frontend/src/features/jailbreak-guard/`：管理页面
