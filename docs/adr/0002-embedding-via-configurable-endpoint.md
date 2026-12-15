# embedding 通过可配置的 OpenAI 兼容端点，默认 Cloudflare Workers AI 的 bge-m3

Go 网关内没有本地 ML 运行时，在进程内引入 ONNX / cgo 或增加一个 Python sidecar 都会改变部署形态。语义引擎因此把 embedding 计算委托给一个可配置的 OpenAI 兼容 `/embeddings` 端点，默认使用 Cloudflare Workers AI 的 `@cf/baai/bge-m3`（1024 维、多语言、零数据保留、约 $0.0118/M 输入 tokens）。这意味着用户文本会发送到所配置的端点，与现有 Qwen3Guard 提示词审计的外发性质一致；文档必须写明数据流向。端点、模型与凭据都可配置，需要“文本不出网关”时可切换到自托管的同款 bge-m3。

**Considered Options**

- 论文原模型 `bge-small-en-v1.5`：否决。英文单语，中文流量不适用。
- 进程内 ONNX / cgo：否决。给网关引入 cgo 与重依赖，部署复杂度高。
- Python sidecar：否决。多一个需要运维的进程。
