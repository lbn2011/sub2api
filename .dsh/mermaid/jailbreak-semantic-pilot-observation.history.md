# jailbreak-semantic-pilot-observation 演进历史

自动生成，勿手改。

## v1 · 2026-12-20 18:39
Document explicit opt-in external embeddings and observation-only pilot; no production rollout implied.
```mermaid
sequenceDiagram
    participant U as 客户端
    participant G as 网关
    participant E as 配置的嵌入端点
    participant M as 内嵌分类器
    U->>G: 请求输入
    G->>G: 既有规则和会话检测
    opt 显式启用语义引擎
        G->>E: 最新轮文本经过归一化和限长
        E-->>G: embedding 或不可用
        G->>M: 计算概率
        M-->>G: pilot 分数只观察
        G->>G: 更新语义计数与脱敏日志
    end
    G-->>U: 保持既有引擎的处置结果
```
