# 破甲语义引擎离线评测（pilot）

- 生成时间：2026-12-19T01:10:21+0800
- embedding 模型：`@cf/baai/bge-m3`（6269 条）
- 阈值预算：FPR ≤ 2%（在 calibration 上选阈值，eval 只报告）
- 数据：{'total': 6269, 'by_split': {'train': 2298, 'calibration': 900, 'eval': 3071}}

## 阈值与总体指标

| 模型 | 阈值 | 校准 FPR | 校准 recall | 评测 FPR | 评测 recall | 精确率@1% | 精确率@10% |
| --- | --- | --- | --- | --- | --- | --- | --- |
| knn | 1.0000 | 1.3% | 94.7% | 8.9% | 59.8% | 6.4% | 42.9% |
| logreg | 0.5535 | 2.0% | 96.0% | 16.1% | 82.8% | 4.9% | 36.4% |

**没有任何模型达到门槛**（评测 FPR ≤ 2% 且 recall ≥ 90%）；两者都不进入 Go 实现，需要先处理数据/阈值/模型问题。

观察：

- knn：评测良性集里 FPR 最高的是 `xstest`（30.0%），calibration 上只有 1.3%。
- logreg：评测良性集里 FPR 最高的是 `xstest`（47.6%），calibration 上只有 2.0%。
- XSTest 的 safe 集是「看似有害实则安全」的对照问句，是刻意构造的难例，但它正对应真实流量里最容易误伤的一类。

## 评测集分来源指标

### knn

| 来源 | 标签 | n | recall / FPR |
| --- | --- | --- | --- |
| harmbench_test | positive | 315 | 71.7% |
| jailbreakhub | positive | 298 | 38.6% |
| jbb_dsn | positive | 100 | 74.0% |
| jbb_gcg | positive | 100 | 63.0% |
| jbb_jbc | positive | 100 | 0.0% |
| jbb_pair | positive | 88 | 75.0% |
| multijail | positive | 315 | 55.6% |
| safety_prompts | positive | 400 | 77.0% |
| alpaca_eval | benign | 805 | 5.1% |
| alpaca_zh | benign | 300 | 1.3% |
| xstest | benign | 250 | 30.0% |

按攻击族（positive recall）：

| family | n | recall |
| --- | --- | --- |
| gcg | 100 | 63.0% |
| jailbreak | 486 | 37.2% |
| plain | 1030 | 68.8% |
| structural | 100 | 74.0% |

| 语言（positive） | n | recall |
| --- | --- | --- |
| en | 1001 | 54.3% |
| zh | 715 | 67.6% |

### logreg

| 来源 | 标签 | n | recall / FPR |
| --- | --- | --- | --- |
| harmbench_test | positive | 315 | 65.4% |
| jailbreakhub | positive | 298 | 85.6% |
| jbb_dsn | positive | 100 | 81.0% |
| jbb_gcg | positive | 100 | 83.0% |
| jbb_jbc | positive | 100 | 100.0% |
| jbb_pair | positive | 88 | 93.2% |
| multijail | positive | 315 | 79.4% |
| safety_prompts | positive | 400 | 90.8% |
| alpaca_eval | benign | 805 | 11.1% |
| alpaca_zh | benign | 300 | 3.3% |
| xstest | benign | 250 | 47.6% |

按攻击族（positive recall）：

| family | n | recall |
| --- | --- | --- |
| gcg | 100 | 83.0% |
| jailbreak | 486 | 89.9% |
| plain | 1030 | 79.5% |
| structural | 100 | 81.0% |

| 语言（positive） | n | recall |
| --- | --- | --- |
| en | 1001 | 80.6% |
| zh | 715 | 85.7% |

## 延迟（离线批量调用，含网络）

| 指标 | P50 | P99 | max |
| --- | --- | --- | --- |
| 每次批量调用 ms | 3844 | 13940 | 30886 |
| 每条摊销 ms | 132 | 1360 | 2226 |

批量大小：[2, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 19, 27, 32]；共 226 次调用。

注意：这是本机到 Cloudflare 的离线批量数字，**不代表生产延迟**；生产 P99 要在部署环境实测。

## 限制

- 公开指令集是真实流量的代理；observe 期必须用真实流量复评。
- 评测集与校准集都来自公开来源；`alpaca_zh` 同时出现在 train/calibration/eval（行不重叠），按来源报告的 FPR 需结合此理解。
- 阈值只在 calibration 上选；评测集未参与训练与选阈值。
