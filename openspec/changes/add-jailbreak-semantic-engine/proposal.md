> Spec issue: [#2](https://github.com/lbn2011/sub2api/issues/2)

## Why

现有破甲检测是本地确定性规则引擎（含混淆归一化、会话累计、输出侧、多引擎共识）。规则擅长字面明确的攻击，但对换一种说法的破甲意图、缺少字面特征的结构化伪装（论文中的 DrAttack 类模板）覆盖有限。Reflex-Guard 论文表明，33M 级 sentence embedding 加轻量二分类器可以在数十毫秒内给出可用的语义危害概率；sub2api 已有共识机制可以容纳这样一路新引擎，而不让它单独误杀。

## What Changes

- 新增「语义引擎」：对现有提取与归一化后的客户端可控文本（复用 Base64 解码等预处理）调用可配置的 OpenAI 兼容 `/embeddings` 端点（默认 Cloudflare Workers AI `@cf/baai/bge-m3`），用 Go 内实现的轻量分类器（KNN / 逻辑回归，由离线评测决定）输出危害概率，并与语义阈值比较。
- 语义引擎接入现有共识，作为第四路引擎参与投票，不能单独阻断；默认关闭，先 observe。
- 语义阈值在独立校准集上按 FPR 预算选择（目标 FPR ≤ 2%），不取 F1 最优。
- 新增管理配置：嵌入端点、模型、凭据、超时、语义阈值、开关；语义引擎不可用时记 unavailable 且不投票（默认 fail-open，沿用现有 fail_closed 开关）。
- 新增离线评测工具：公开中英数据集、用户提供的 2 条真实破甲提示词（仅作 OOD 定性样例）、良性语料；按来源分组留出评测集；产出 KNN / 逻辑回归 / 阈值的评测报告与延迟数据。
- 文档：`GLOSSARY.md`、`docs/adr/0001`、`docs/adr/0002`、`docs/JAILBREAK_GUARD.md` 增加语义引擎说明。

## Capabilities

### New Capabilities
- `jailbreak-semantic-engine`：语义引擎的配置、embedding 调用、分类器、投票与运行态。
- `jailbreak-semantic-evaluation`：离线评测协议、数据集清单、阈值校准与上线门槛。

### Modified Capabilities
- `jailbreak-guard`：共识引擎列表从三路扩展为四路（rule / session / output / embedding）。

## Impact

- 后端：`backend/internal/securityaudit` 新增 embedding 客户端、分类器、语义引擎、配置与共识接入；`jailbreak_types.go`、`jailbreak_guard.go`、`jailbreak_consensus.go` 调整；管理接口与运行态字段扩展。
- 前端：`frontend/src/features/jailbreak-guard/` 配置表单新增语义引擎开关、端点、阈值等字段。
- 外部依赖：运行期调用配置的 embedding 端点（默认 Cloudflare Workers AI）；文本会发往该端点，需在文档中写明。
- 数据：离线评测脚本与数据清单入库；原始公开数据与真实评测集不入库。
