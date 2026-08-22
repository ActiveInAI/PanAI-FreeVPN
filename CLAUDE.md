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
- 无限量组永不自动封号;限速只落在限量号上
- XTLS Vision 暂不推(现役四台均无 flow)
- 对外品牌 = Arch-GPT VPN(前端可见处);内核 = PanAI-FreeVPN(不可见处)
- spark01 是备用维护通道(用户 2026-08-23 定,防 spark02 损坏断网不可维护):
  用户级安装(~/.local/bin、~/.config,**无 root、无 TUN、不接管路由**)——
  它是 k8s 控制面,root 级/路由级改动的爆炸半径不值得为一个备用通道去冒。
  spark01 = 服务器专用-001,spark02(本机)= 服务器专用-002。
  部署脚本:scripts/deploy-spark01-backup.py

## gstack (recommended)

This project uses [gstack](https://github.com/garrytan/gstack) for AI-assisted workflows.
Install it for the best experience:

```bash
git clone --depth 1 https://github.com/garrytan/gstack.git ~/.claude/skills/gstack
cd ~/.claude/skills/gstack && ./setup --team
```

Skills like /qa, /ship, /review, /investigate, and /browse become available after install.
Use /browse for all web browsing. Use ~/.claude/skills/gstack/... for gstack file paths.
