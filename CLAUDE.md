# PanAI-FreeVPN 项目规约

## 验证纪律 —— 这一条排在所有工程规范之前

这个项目 2026-08-22 一晚查出的缺陷,**没有一个是"忘了做"**,全部是
"做了,但验的不是那件事":

| 缺陷 | 为什么长期没人发现 |
|---|---|
| 每节点计量三台远端从来没工作过 | `-pattern user>>>` 裸拼进 ssh,`>>>` 被远端 shell 当重定向;而空结果又被当成"这个节点没有流量"记进账 |
| 限速设施只活在内核里,代码重建不出来 | 建表模板守卫是"表在就跳过",表一清 `nft add element` 静默失败,错误还被 `2>/dev/null` 吞掉 |
| 到期处置在仓库里还是"停用" | 生产早已改成限速,照仓库部署会退回去 |
| 测试套件 9/10 失败挂了几周 | **没有任何东西会去跑它** |
| 托盘一直显示旧账号 | 配置是 600 root-only,`local_uuid()` 的 PermissionError 被 `except: pass` 吞掉,返回 None 后界面照常显示上次缓存 |
| 仪表板少报一个节点 | 节点清单是写死的字符串,停在三节点的年代 |
| 部署脚本产出的新节点没有后量子加密 | `decryption: "none"`,而链接上只是少一个参数,肉眼看不出 |
| 限速规则重建只成功一半(2026-09-07) | `nft flush chain` 只清规则、**meter 会留下**,第二次 `add` 同名 meter 报 "overlaps an existing set";错误被 `2>/dev/null` 吞掉后,链里只剩一半规则 —— 下载方向静默不限速。**是负向测试抓到的,不是复查发现的** |
| TUN 断网:节点豁免漏了一台(2026-09-07) | 装在机器上的 `vpn-mode.py` 是旧版,节点豁免**写死成三个 IP 的字面量**,新登记的 NZL 不在里面 —— 去连它的流量被 TUN 自己吃掉,日志只留一句 `i/o timeout`,像是节点坏了。仓库版早已改成读 `nodes.json` 自动豁免,**但没人核对过装的和仓库的是不是同一份** |

同一晚我(助手)自己也犯了**七次**同类错误:扫描器认字面前缀而非真实载荷、
按错误路径扫描得出假阴性、正则跨过 `</summary>` 边界、读管道末端 `tail`
的退出码当脚本的、读未排序数组的尾部当"最新"、用窗口式匹配把注释当代码、
在 GTK 纯文本对话框里写 markdown 强调却没看过界面长什么样。

### 因此,动手前后各问一遍

**写判据时**
- 这个判据为真时,目标**有没有可能仍然是假的**?(前缀相同、长度不同 →
  只查前缀等于没查)
- 我查的是"配置写没写对",还是"它真的做了那件事"?后者才算数。
  能让它照真实状态跑一遍(dry-run / `-test` / `-d`)就别只读文件。
- 失败会不会被当成通过?空结果、非零退出码、被 `2>/dev/null` 吞掉的错误,
  都要显式当作失败 —— 不确定就不放行。

**读结果时**
- 退出码取的是管道里哪一环?(`cmd | tail` 的 `$?` 是 `tail` 的)
- 数组/日志的"最后一条"是不是真的最新?先确认它有序。
- 结果依不依赖调用方式?(相对路径 vs 绝对路径、cwd、以谁的身份运行)
  同一份代码换个调用方式给出不同答案,等于没有检查。

**改完之后**
- 做**负向测试**:把它改坏,判据必须变红。只验"能通过"会得到一个
  什么都不检查也能通过的假绿灯。
- 界面上的改动要**看一眼界面**,不要只看编译通过。
- 新增判据至少跑一次**全量**,不要只跑 `--only`。

## 一条命令看全局

    python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py          # 全量 A–P 共 16 层
    python3 ~/dev/PanAI-FreeVPN/scripts/selftest.py --quick  # 跳过耗时项

只读,不改配置。命令一律写绝对路径 —— 相对路径从家目录粘过去只会得到
No such file,详见 docs/RUNBOOK.md。

## 既有决令(不要在未获明确授权时推翻)

- REALITY 伪装目标 `www.apple.com`
- 四台的 REALITY 与 ML-KEM-768 密钥**各自独立**,不统一
- 不限制组与独任岗永不自动封号(面板 update_user 有中心守卫拦 auto=true 的停用)
- **所有账号允许全球网络登录**(2026-09-07 定)。非深圳电信只飞书提示,
  不限速、不断线、不封号。想恢复处置必须显式改 `network_watch.action`,
  代码里不再有"某类违规写死限速"的分支
- **会封号的只有一件事:并发 IP 超过 5**(只对职能号生效)。
  封号 = `enable=false` → 四台准入一并移除;通知走私发 + AIGC部门组群 + 主群,
  正文必须自带解封步骤
- **我方节点自代理只提示,不封号**(用户 2026-09-08 定)。
  这个判据会被我方自身流量触发:2026-08-25 方案专用某号被它封停,
  4 小时后人工核实"触发源确认为运维排障流量误经我方 NLD-AMS-A1 节点自代理,
  非账号方二次代理",只能人工恢复。一个会把运维自己的排障流量算到用户头上的
  判据,不该有封号权。
  真正的阻断在内核:四台的 nft `node4` 集合丢弃节点间 443 互访(实测两个方向
  都不通)。检测保留,是为了那道防护失效时能被看见 —— 通知里要求人工核实
- 配额两层:单节点 10GB 只是**降速阈值**(超了只在那台降到 1MB/s,换节点仍满速);
  合计 **300GB** 才是总额度,用尽则四台一起降到 10KB/s。
  **总额度是常量,加减节点恒为 300GB** —— 不许写成"各节点上限之和"
- 免记录 = 架构专用、全栈专用**两个组**,其余一律统计(2026-09-07 由五组收缩)
- 编制 229:独任岗 3 + 独任岗免记录 2 + 不限制组 64 + 职能号 160。
  访客专用已改名**外援专用**;会议室专用属**不限制组**
- XTLS Vision 暂不推(现役四台均无 flow)
- 对外品牌 = Arch-GPT VPN(前端可见处);内核 = PanAI-FreeVPN(不可见处)
- spark01 是备用维护通道(用户 2026-08-23 定,防 spark02 损坏断网不可维护):
  用户级安装(~/.local/bin、~/.config,**无 root、无 TUN、不接管路由**)——
  它是 k8s 控制面,root 级/路由级改动的爆炸半径不值得为一个备用通道去冒。
  spark01 = 服务器专用-001;**spark02(本机)= 服务器专用-006**
  (2026-09-08 用户确认已切换。此前本文件写的是 服务器专用-002,
  而 /etc/xray-client/identity.json 早已是 -006 —— 决令文件与机器实况
  分叉了。身份以 identity.json 为准,本文件跟着它改,不要反过来。)
  部署脚本:scripts/deploy-spark01-backup.py
- A2 上有一套 **A1 双主值守**(cron 每 5 分钟探 A1 的 `/healthz`,三连败自动接管)。
  **计划内施工前必须先暂停它** —— 重启面板不会误判死(探针归 nginx),
  但万一真的误接管,`failback.sh` 会把 A2 的旧 roster 覆盖回 A1,
  改动会在"看起来回切成功"的外表下被静默回滚。流程见 docs/RUNBOOK.md 第 10 节
- 现行唯一文档是《运维管理文档》(scripts/gen-ops-doc.py 生成)。
  另两份指南与 gen-guides.py 已于 2026-09-07 弃用,移入 docs/deprecated/

## gstack (recommended)

This project uses [gstack](https://github.com/garrytan/gstack) for AI-assisted workflows.
Install it for the best experience:

```bash
git clone --depth 1 https://github.com/garrytan/gstack.git ~/.claude/skills/gstack
cd ~/.claude/skills/gstack && ./setup --team
```

Skills like /qa, /ship, /review, /investigate, and /browse become available after install.
Use /browse for all web browsing. Use ~/.claude/skills/gstack/... for gstack file paths.
