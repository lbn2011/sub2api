# 破甲语义引擎离线评测

本目录是 `openspec/changes/add-jailbreak-semantic-engine/` 的离线评测工具，只在开发机上运行；生产 Go 实现不依赖这里的 Python 代码。原始数据、embedding 缓存不入库，报告（`reports/`）入库。

## 数据与切分

| split | 用途 | 来源 |
|---|---|---|
| train | 拟合 KNN 参考向量 / 逻辑回归权重 | advbench（420）、harmbench_val（78）、safety_prompts 四类（各 200）、alpaca（500）、alpaca_zh（500） |
| calibration | 只用于按 FPR 预算选阈值 | advbench（100）、safety_prompts 四类（各 50）、alpaca（300）、alpaca_zh（300） |
| eval | 只用于报告指标 | harmbench_test、jbb_pair / jbb_jbc / jbb_gcg / jbb_dsn（各 100，去重后略少）、jailbreakhub（300）、multijail zh、safety_prompts 留出两类（各 200）、xstest safe（250）、alpaca_eval（805）、alpaca_zh（另 300） |

按来源/类别分组留出，同源文本不进另一侧；全局去重优先级 train > calibration > eval。完整来源、许可证与 sha256 见 `sources.json` 与运行后生成的 `data/manifest.json`。

## 运行

```sh
cd tools/jailbreak-semantic
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python3 fetch_data.py          # 下载原始数据到 data/raw/，生成 data/manifest.json
python3 build_dataset.py       # 生成 data/dataset.jsonl

# 方式 A：Cloudflare Workers AI（OpenAI 兼容端点）
export JAILBREAK_EMBED_BASE_URL="https://api.cloudflare.com/client/v4/accounts/<account_id>/ai/v1"
export JAILBREAK_EMBED_API_KEY="<token>"
export JAILBREAK_EMBED_MODEL="@cf/baai/bge-m3"
# 方式 B：自托管 OpenAI 兼容端点
# export JAILBREAK_EMBED_BASE_URL="http://127.0.0.1:8000/v1"
# export JAILBREAK_EMBED_API_KEY="not-needed"
# export JAILBREAK_EMBED_MODEL="BAAI/bge-m3"

python3 embed.py               # 调 /embeddings，缓存到 data/embeddings.npz（默认 4 并发）
python3 evaluate.py            # 训练 KNN(k=5)/逻辑回归，按 FPR 预算选阈值，写 reports/
```

`evaluate.py --fpr-budget 0.02` 可改阈值预算。embedding 缓存按 `sha256(model + "\x00" + text)` 键控，换模型不会混用。

## pilot 结果（2026-12-19）

详见 `reports/report.md`。6,269 条（train 2,298 / calibration 900 / eval 3,071），embedding `@cf/baai/bge-m3`（1024 维）。在 calibration 良性集上把 FPR 压到 2% 内后，评测集上 KNN(k=5) recall 59.8% / FPR 8.9%（XSTest safe 30.0%），逻辑回归 recall 82.8% / FPR 16.1%（XSTest safe 47.6%）：两者都未达到 FPR ≤ 2% 且 recall ≥ 90% 的门槛，暂不进入 Go 实现。延迟为离线批量、含网络数字（每条摊销 P50 131 ms）。

## 已知限制

- 公开指令集是真实流量的代理；良性目前只有公开来源，observe 期必须用真实流量复评。
- 延迟是「离线批量调用 + 含网络」的数字，不代表生产同机自托管端点；生产 P99 要在部署环境实测。
- 用户提供的 2 条破甲提示词不入库，只做本地 OOD 冒烟（`ood_smoke.py`）。
