# 六类问题处理记录（2026-09-13）

## 生产连续性与位置入口

四台仅执行 nginx 平滑 reload，未重启 Xray 或主机。Xray 进程启动时间均为
8 月；实际四条 VPN 出口请求成功，出口与节点匹配。位置路径分别用浏览器和
VPN UA 检查，24 次均为 404；指定测试账号订阅 8 次检查均符合 200/404 预期。

A2 值守曾在回滚期间暂停，随后原文恢复；A1 健康探针 200、A2 未接管。
每台恢复副本：`/root/panai-loc-rollback-20260913-codex/`。
荷兰节点旧备份是指向现役文件的软链接，本次没有使用该失效备份。
`rollback-locfix.py` 已重写为默认只读、针对位置块的删除工具，5 项离线测试通过。

## 未验证代码与客户端路线

客户端撤回 `af5a5b1` 的定位权限和自动上报。恢复原生 `android/` 独立 CI，
补齐 Gradle 8.10.2 wrapper 和官方发行包 SHA-256 校验。
实际执行 `assembleDebug` 和 `lintDebug` 成功；修复了 lint 发现的 16 处 API
兼容性错误，未屏蔽 lint。APK 的 manifest 和 DEX 已核验，不含定位权限或上报器。

本机 ARM64 通过现有 QEMU 与缓存中的官方 Ubuntu amd64 用户态库运行 AAPT2，
未安装系统包。构建缓存位于 `~/.cache/panai-vpn-build/`。开发 APK 不带完整内核，
不作为客户软件分发。Rust 核心 7 项测试、Tauri TypeScript 检查与构建通过，页面
经过真实浏览器查看及空输入按钮测试。

客户继续使用现有第三方客户端，取消“把 Tauri 壳当 VPN 交付”的路线。
Tauri 页面与包说明明确标识预览，安装包仅手动构建，不再因标签创建发布。
双方策略文档已统一，原生开发与客户发布的边界见 `docs/CLIENT_STRATEGY.md`。

**外部阻塞：GitHub Actions 账户额度。** 最近的工作流在任何 step 启动前被
GitHub 以付款/支出上限原因拒绝；仓库也未配置 Android 运行器或签名 secrets。
本地构建成功不能证明云端 CI 已运行。未修改账单、额度、仓库可见性或凭据。
旧 Python MVP 测试入口引用已不在当前源树的包，不属于现行构建链，未将它算作通过。

## 部署与值守源码

`deploy-panel.py` 统一管理 A1 的 19 个 Python 和 10 个前端文件，建立 SHA-256
基线、拒绝未知热修、先编译、保存恢复副本并验证健康。前端旧哈希资源保留，后端
有变化才重启面板；变更期间自动暂停/恢复 A2 值守。当前 29 文件与生产完全一致，
已初始化 `/opt/panai-panel/.panai-deployment.json`，实际 `--apply` 返回
`unchanged; no restart`。没有为演示部署而重启生产。

四份现役值守脚本已从 A1/A2 纳入 `server/standby/`，不包含凭据配置。
`check-ops-drift.py` 校验源码、cron、接管状态与四台有效 nginx 配置，已纳入
自检 J 层。测试覆盖漂移、缺失证据、暂停 cron 等负向情况。

## 测试遗留

A1 `/tmp` 实际发现 7 个测试脚本，逐一确认普通文件、root 所有且无进程使用。
已移到 `/root/panai-test-cleanup-20260913/`，原路径全部清空，恢复目录仅 root 可读。
未执行这些脚本。`peer_locfix.py` 原本不存在。

新增 `verify-loc-rollback.py` 固定使用指定服务器测试账号，经物理网卡验证
订阅白名单，订阅标识仅在进程内使用，不打印链接、内容或凭据。
历史“拉过订阅却零流量”提示保留，不清写客户记录或审计历史。

## 会话环境

本会话 shell/SSH 正常。已安装 Claude Code 2.1.269，新进程能正常启动；
其他旧会话进程未被强杀，避免中断用户工作。

`~/.local/bin/burnwatch` 已移除硬编码 Fable/sol/ultra 要求，改为读取 provider
配置核对，并移除自动改写 Codex 配置的逻辑。6 个模型匹配用例及完整隔离模拟
运行通过，证明非 ultra 配置保持原样。未运行真实告警发送。
原脚本恢复副本：`~/.cache/panai-vpn-build/burnwatch.before-20260913`。

## 验证

- 全局 `selftest.py --quick`：181 通过、1 历史提示、0 失败；耗时 185 秒。
  跳过热切换和恢复演练，以维持现网连续性。
- 主仓库 `tests/`：34 通过；面板测试：158 通过。
- Android debug APK 构建与 lint 通过；Rust 7 测试通过；Tauri 检查/构建通过。
- 两仓库敏感信息扫描通过；主仓库旧测试的 5 组 UUID 换成明确占位值，扫描规则未放宽。
- 运维漂移检查通过；现场无变更部署演练无重启。

本记录区分已执行验证和外部阻塞，不声称已发布完整自研 VPN 客户端，也不将
GitHub 未启动的 CI 或其他旧会话的进程重启记为完成。
