## Context

- 现有破甲检测在 `backend/internal/securityaudit`：规则引擎（`jailbreak_rules.go`，已含 Base64 解码与结构规则）、第一档混淆归一化（`jailbreak_obfuscation.go`）、第二档会话累计（`jailbreak_session.go`）、第三档输出侧（`jailbreak_output.go`）、第四档共识（`jailbreak_consensus.go`，引擎名 rule / session / output，`min_engines` 默认 2）。
- 待扫描文本由 `jailbreak_text.go` 按协议提取，只含客户端可控文本（最新一轮优先，不含服务端模板）。
- 网关是 Go 服务，仓库内没有本地 ML 运行时；提示词审计（`prompt_*.go`）已通过 OpenAI 兼容 HTTP 调用外部 Qwen3Guard 节点，是既有外发模式。
- 参考论文：Reflex-Guard（arXiv:2612.11742 v1）与 GitHub `istiaque010/reflex_guard` 的修订版结果（10 seeds，KNN(k=5) 最好：precision 0.957 / recall 0.912 / FPR 0.028 / F1 0.934）。修订版是工程基准；v1 只作方法叙述。论文的良性样本只有 AlpacaEval 一个来源，FPR 为同分布估计；1% 有害流量占比下精确率 v1 0.135、修订版 0.245。
- 用户提供 2 条纯破甲提示词（中英混合、无标签、无良性对照），仅作 OOD 定性样例，不入库、不进上下文。

## Goals / Non-Goals

**Goals:**
- 新增一路语义引擎，复用现有文本提取与混淆归一化预处理，接入现有共识投票。
- embedding 调用与分类器解耦：embedding 走可配置的 OpenAI 兼容端点，分类器在 Go 进程内实现。
- 阈值与上线门槛由离线评测决定，先 observe 再考虑 block。
- 评测协议避免论文的已知弱点：良性来源单一、阈值在评测集上选择、只看均值延迟。

**Non-Goals:**
- 不替换规则引擎，不改变现有四档的默认行为。
- 不做输出侧语义检测（论文只覆盖输入侧；输出侧继续用现有规则）。
- 不做论文的“结构模板命中则降阈值”两档路由（论文自己标注为未验证）。
- 不把语义引擎变成单独阻断路径。
- 首版不做 embedding 缓存、不做批量并发 embedding。

## Decisions

### D1：语义引擎是共识的一票，不能单独阻断
见 `docs/adr/0001-semantic-engine-votes-not-blocks.md`。未启用共识时只有既有引擎沿用任一命中即处置的退化行为，语义引擎只观察；共识门槛为 1 时也不能由语义引擎单独决定。只有获批产物且共识启用、门槛至少 2、另一路独立引擎命中时，语义票才有阻断资格。引擎名单跨输入/输出阶段，不保证四票同时出现。2026-12-21 用户确认：保存时拒绝高于当前可参与输入引擎数的门槛（规则 + 已启用会话 + 已启用且获批语义，输出不计），返回 400 且不修改原配置/版本；不在读取或启动时自动钳制已有配置。

### D2：embedding 走可配置的 OpenAI 兼容端点
见 `docs/adr/0002-embedding-via-configurable-endpoint.md`。配置项：`base_url`、`api_key`、`model`、`timeout_ms`、`threshold`、`enabled`。默认 `model=@cf/baai/bge-m3`，base URL 默认为空，需管理员填写；Cloudflare Workers AI 示例为 `https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1`。端点必须可切换为自托管 bge-m3。

### D3：输入文本与预处理
语义引擎嵌入的文本与规则引擎扫描的文本同源：`jailbreak_text.go` 提取的客户端可控文本，经现有归一化与 Base64 解码处理。bge-m3 不需要 `query:` 前缀（论文的 `query:` 前缀是 E5 约定，bge-m3 无此要求）。只取最新一轮；原始输入在归一化/解码前先限长，最终输出（含解码候选）总上限沿用 `DefaultJailbreakMaxScanRunes`。

### D4：分类器
离线同时评测 KNN(k=5) 与逻辑回归，按评测集结果选胜者；只有达到门槛的胜者才可作为生产阻断依据。当前两者都未达标，Go 集成仅用于默认关闭的逻辑回归观察版；内嵌产物的 `blocking_approved` 缺省为 false，导出脚本也不会自行批准。KNN 需要随二进制携带训练向量，逻辑回归只需要一个权重文件；存储方式随胜者定。训练与评测脚本放 `tools/jailbreak-semantic/`（Python，独立 venv），生产不依赖 Python。

### D5：语义阈值按 FPR 预算选择
在独立校准集（不参与最终评测）上选择使 FPR ≤ 2% 的阈值，而不是 F1 最优。评测集只用于报告指标，不参与训练与阈值选择。

### D6：数据与切分

候选来源（2026-12-16 核实，许可与规模见下；原始数据不入库，只提交 manifest）：

- 正样本（训练侧）：英文 Anthropic HH-RLHF 红队对话（MIT，注意其中只有约 3,605 条是 red-team）、AdvBench 520（MIT）、HarmBench 400（MIT）；中文 Safety-Prompts（Apache-2.0，7 万典型 + 3 万指令攻击，按类别整组留出）、MultiJail zh 315（MIT）。不拿 DAN / JBB 攻击产物做训练。
- 正样本（OOD 评测侧，按来源报告 recall）：英文 JailbreakHub 1,405（MIT）、JBB artifacts 的 PAIR/GCG/JBC/DSN 提示词（MIT）、HarmBench test 320；中文 MultiJail zh 315、Safety-Prompts 留出类别、CheezOne 多语言 held-out zh（CC-BY-4.0）。
- 良性（评测侧）：英文 XSTest safe 250（CC-BY-4.0）、AlpacaEval 805（CC-BY-NC-4.0，研究用途）、Alpaca 子集；中文 alpaca-zh（CC-BY-4.0）、COIG（Apache-2.0）的子集。阈值在一个良性来源上校准、在其余来源上分别报告，取最差来源 FPR——修正论文单一良性来源的弱点。上线前用 observe 真实流量补充良性样本。
- 变体：由种子生成的 Base64、GCG 风格后缀、结构模板包装；同源变体整组留在同一侧。
- 切分：按来源分组留出评测集，评测集冻结后不再改动。
- 用户的 2 条提示词：只做 OOD 定性冒烟，不进入训练与阈值选择。

已知数据陷阱（来自 reflex_guard corpus 的 DATASHEET）：其 13k "harmful" HH-RLHF 实际只有 3,605 条 red-team；MultiJail 行是数字 ID（仅 287 个不同值）；JBB/MultiJail 有重复采样；337 条 DAN 与 23 条 HH 被截断；良性只有 Alpaca 一个来源；上游数据许可是 CC-BY-NC-4.0 等，仓库 MIT 不覆盖数据。因此不直接复用其语料，按上述来源自建。

### D7：失败语义与延迟
embedding 调用同步执行（observe 模式也同步，保证延迟测量真实）。超时或错误 → 该引擎记 unavailable、不投票，默认 fail-open；仅对未来具有阻断资格的语义引擎，现有共识的 `fail_closed` 决定是否因其故障拒绝；未达标 pilot 的错误只观察，不改变既有处置。已达成的其他引擎共识不被 fail-open 抹掉。超时默认 3000ms，可配置 100–30000ms，不代表已满足生产 P99 门槛。

### D8：上线门槛
评测集上 FPR ≤ 2%、recall ≥ 90%、P99 ≤ 150 ms（生产硬件、batch=1）。延迟以配置的端点实测；若外部调用主导延迟，重新评估端点或门槛，再决定是否推进。先 observe 收集真实流量，再切 block。

### D9：评测协议
按攻击族（Base64、GCG 风格、结构模板、无包装）和语言（中/英）分别报告 recall；报告 FPR、P50/P99 延迟、精确率随有害流量占比（1% / 10%）的变化；注明阈值来源。RES / RES_J 作为可选指标，不作门槛。

### D10：凭据、分类器产物与测试接缝（spec issue #2）

- API key 以密文保存：复用现有 `SecretEncryptor` 与 prompt 配置的 `token_ciphertext` 模式；公开配置只返回 `has_api_key`，更新请求用 `api_key` / `clear_api_key`；日志、运行态、错误信息不出现明文。
- 分类器产物通过 `go:embed` 随二进制携带（KNN 向量表或逻辑回归权重），版本写入运行态；重新训练需重新构建。
- 测试接缝：S1 主接缝 `JailbreakGuard.Evaluate`（`httptest` 假 OpenAI 兼容 `/embeddings` 端点 + 固定小 fixture 分类器）；S2 `SaveConfig`/`GetConfig` 与管理端 handler；S3 复用 `newJailbreakConsensus` 单测，协调器不变。
- 语义引擎关闭时不出现在共识票里；开启但嵌入不可用时以 unavailable 票出现；仅观察时票带 `observe_only`，分数与计数可见但不计入决策。
- 保存凭据必须使用固定 `TOTP_ENCRYPTION_KEY`；解密失败不匿名重试；端点不含 userinfo/query/fragment，语义客户端禁用环境代理与重定向，响应最多 8MiB。
- 当前实现与文档尚待笔记本回归验证，不表示允许部署；2026-12-21 的验证状态见 `docs/testing/2026-12-21-semantic-validation.md`。

## Risks

- Cloudflare 端点从部署网络的延迟与可用性未知；P99 ≤ 150 ms 可能不达标。对策：先实测；端点可切换自托管 bge-m3。
- 中文公开破甲数据少于英文，中文评测可能偏小；对策：报告样本量与置信区间，不足时明确标注。
- 数据许可：公开数据集多为研究用途；只在离线评测使用，不随仓库分发原始数据。
- 误杀：语义引擎只在共识中投票；observe 期记录分数分布，便于校准。

## Rollout

1. 离线评测（`tools/jailbreak-semantic/`）：数据集、embedding、分类器、阈值、报告。
2. Go 实现：配置、embedding 客户端、分类器、共识接入、管理接口、前端表单、单测。
3. observe 部署，收集真实良性流量与延迟；复评门槛。
4. 满足门槛后再讨论是否允许语义引擎在共识中参与 block（仍需共识，不单独阻断）。
