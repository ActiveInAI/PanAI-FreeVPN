# 已弃用文档

这两份指南与只服务它们的生成器 `gen-guides.py` 于 **2026-09-07** 弃用。

| 文件 | 原位置 |
|---|---|
| `PanAI-FreeVPN-安全运维与隐私保护指南-管理员版.safe.html` | `docs/` |
| `PanAI-FreeVPN-团队安全接入指南-全平台用户版.safe.html` | `docs/` |
| `gen-guides.py.retired` | `scripts/gen-guides.py` |

**现行唯一文档是《PanAI-FreeVPN 运维管理文档》**，由 `scripts/gen-ops-doc.py`
从生产数据生成。

保留而不是删除，是因为里面有一部分叙述性内容（隐私原则、发放与回收流程）
尚未并入运维管理文档。要用就从这里取，但**不要再更新它们** ——
一份没人维护、又还摆在 `docs/` 现行位置的文档，比没有文档更容易误导人。
自检 P 段会守住这一条：这两份文件一旦回到 `docs/` 下就报错。
