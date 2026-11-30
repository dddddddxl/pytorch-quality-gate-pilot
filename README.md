# PyTorch 上游同步门禁试点

仅用于个人私仓验证，不替代组织 Quality Gate，也不运行 PR 里的模型代码。
试点复用 HYGON-AI/quality-gate 的原生文件合规扫描，再逐文件判定
`COPYRIGHT.NEW_SOURCE_HEADER_REVIEW`（advisory）。其余合规结果按原等级保留；
本试点不执行组织门禁的 SAST、质量或其他独立扫描器。

对照基线：pytorch/pytorch v2.12.0，`0d62256a2b23365f8e1604297eb23a6545102aa8`。
分批同步时，在下游 PR 正文每行写一个已合入的官方 PR：

    Upstream-PR: https://github.com/pytorch/pytorch/pull/100435

先比基线，再比本批次：须同路径、普通文件、同 Git mode 和 blob SHA。
按 PR 匹配还要求官方 PR 的文件清单确实包含该文件及其 blob，并在合入的
commit tree 再次验证。未合入、来源不明、网络错误或未命中保留原提示。
GitHub 未标 merged 的外部落地流程暂不支持。最多核对 12 个 PR、
每个 PR 3000 个路径、单次作业 250 个上游 API 请求；超出范围不授予豁免。
后台使用 GitHub 托管运行器和只读 token；这是普通 pull_request 私仓试点，
不是面向不受信任 fork 的组织级强制策略。禁止把试点视为全量合规 PASS。

本地单测：`python -m unittest -v test_pilot`。PR 打开、追加提交、重新打开、
编辑正文均触发，作业摘要和日志展示逐文件证据。
