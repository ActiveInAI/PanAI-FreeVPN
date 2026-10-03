# 内部 CA 吊销信息维护

2026-10-01 实测：Windows 已信任内部 CA，但旧站点证书没有 CDP/OCSP
地址；Schannel curl 返回 `CRYPT_E_NO_REVOCATION_CHECK`。已有 CA 签名
CRL 安装到当前用户 CA 库后，默认严格 curl 的域名/IP访问均为302、TLS0。

## 已部署

- `scripts/internal-crl.py`：签名验证、有效期和版本检查；发布的仅是公开
  CA 证书及 CRL，私钥不离开本机。外部写入结果不明时留下 pending 标记，
  阻止自动重试，必须核对目标状态后人工处理。
- S4 Kuma现有持久化静态目录 `upload/archgpt-pki/` 提供
  `https://status.in.arch-gpt.com/upload/archgpt-pki/ca.crl` 与 `ca.crt`。
  不修改网关配置、不重启容器。下载后必须独立核验 CA 指纹、CRL签名和有效期。
- 常在线S2每日03:10以root加密凭据签发，03:15经受限通道发布公开CRL到S4。
  Notebook旧两个定时器已停用；原明文密钥已按用户明确确认退休，加密恢复副本保留。
- Windows独立同步脚本 `scripts/sync-internal-crl.ps1`：直接从NAS下载，
  无需WSL或本地代理；使用CryptoAPI验证签名和时间，拒绝旧版覆盖新版。
  当前用户与机器级更新均已安装；管理员实测SYSTEM任务LastTaskResult=0。

## root加密凭据签发迁移（已完成，以下为安装参考）

在本机WSL的CA持有者账号执行，安装程序从 `SUDO_USER` 查找家目录：

```bash
sudo bash ~/dev/PanAI-FreeVPN/scripts/install-root-crl.sh
~/.venvs/ai/bin/python ~/dev/PanAI-FreeVPN/scripts/install-crl-client.py
```

第一步新增 `/etc/credstore.encrypted/archgpt-ca-key.cred`、
`/etc/archgpt-pki/`、`/var/lib/archgpt-pki/` 和
`archgpt-root-crl.service/timer`，在root拥有的主机密钥保护下加密保存CA私钥。
服务仅在受保护的运行时凭据目录中解密，用系统OpenSSL签发CRL；不生成
新的持久化明文私钥、不安装依赖、不改Xray。没有TPM时这是软件和OS权限保护，
不能称硬件密钥托管。现有口令加密的 `ca.key.enc` 备份保持不变。

第二步先验证root签发产物，再切换现有用户任务为只分发签名CRL，
不读取签名私钥；用户任务改为03:15，root签发为03:10。
root OpenSSL数据库成为签发的吊销记录来源；如果旧JSON台账非空，
安装程序拒绝迁移，防止丢弃已经登记的吊销。

确认root服务成功、NAS文件最新、Windows严格访问通过后，才可明确退休
CA持有者家目录下这一项旧文件：`~/.config/archgpt/ca/ca.key`。

```bash
sudo bash ~/dev/PanAI-FreeVPN/scripts/retire-root-crl-plaintext.sh --confirm-retire-plaintext
```

程序核验加密凭据、签发结果和用户分发产物一致后，只删除上述旧文件。
不声称能从WSL虚拟磁盘、快照或已有备份中安全擦除历史数据。
原阶段签发位于本机WSL；2026-10-03已完成迁至S2（见下文）。Windows下载不依赖WSL。
若签发源超过7天不可用，CRL会过期，客户端应拒绝严格验证，不能无限延长有效期。

## Windows机器级更新（本机已完成，其他终端为安装参考）

将审阅过的脚本复制到Windows本地目录后，在管理员PowerShell7运行：

```powershell
& '<Windows本地目录>\sync-internal-crl.ps1' -InstallMachine
```

这会把同一张、固定SHA256指纹的公开根CA及签名CRL安装到
`LocalMachine`库，并新增 `ArchGPT-InternalCRL` SYSTEM任务（每日03:30和正常
开机时执行）。脚本保存到受管理员/SYSTEM控制的
`C:\ProgramData\ArchGPT-InternalPKI`。不改变PowerShell执行策略、不重启设备。
本机管理员已在2026-10-02安装并执行验收；其他终端需各自管理员安装，未批量验收。

其他获授权的Windows设备可携带公开 `ca.crt` 和签名 `ca.crl` 离线引导：

```powershell
& '.\sync-internal-crl.ps1' -InstallMachine -RootCertificateFile '.\ca.crt' -InputFile '.\ca.crl'
```

脚本会先核对CA指纹与CRL签名、时间，再写机器库。全网发布不等于所有员工
设备已经注册；其他设备仍须各自管理员执行受控安装。现有网关证书未重签，
其中CDP/OCSP仍为空；本次使用本地CRL分发方案，不宣称已经部署OCSP。

## 回滚与观察

2026-10-02 安装恢复：初版安装脚本使用 `%X` 输出CRL编号，编号小于16
时会生成单个十六进制字符；OpenSSL ASN.1整数解析拒绝它（`short line`）。
已改为完整字节表示，并用实际安装脚本的格式化片段测试0、5、255、4095
及真实OpenSSL签发。已经部分安装的主机不要重跑初装或重置数据库，执行：

```bash
sudo bash ~/dev/PanAI-FreeVPN/scripts/repair-root-crl-number.sh
```

恢复脚本只为奇数长度的现有编号补前导0，保留数值、先备份，再启动新签发
任务并核验签名、启用定时器。既有加密凭据和CA数据库不重建，原明文不删除。
主机密钥“不位于加密介质”的提示说明软件主机密钥保护的限制，不是此次
CRL编号解析失败的原因。

- root安装失败时保留原明文和旧流程，不自动重试或删除源文件；检查已创建
  的固定路径及服务结果再处理。普通签发失败不覆盖既有公开CRL。
- 切回用户流程的副本在 `~/.local/state/archgpt-internal-crl/client-backup/`。
  只在明文尚保留时才能切回旧直接签名方式；退休后必须保留加密签发器，
  或由CA持有者使用加密备份恢复，不自行写出普通用户可读的明文。
- Windows回滚：先停止并注销唯一任务 `ArchGPT-InternalCRL`；根据本次安装
  的CRL哈希删除对应机器CA库CRL。只在本次新加根CA时删除该固定指纹根，
  不删除其他根、不清空整个证书库。保留旧的当前用户CRL保障已有应用。
- 检查签发服务Result、发布pending标记、NAS签名/到期时间和Windows任务结果。
  原24小时观察已按用户要求提前关闭（217样本、17.79小时），不自动恢复。
  用户要求短期不进行任何设备重启验收。

2026-10-03当前核验：root签发与用户分发Result=success/0；NAS下载的CRL签名
验证通过，第8版，截止2026-10-09 19:10 UTC，与本机公开产物一致。
该段为迁移前快照；最新签发/发布源已经是S2，见下文实际验收。

## 迁至常在线S2（已实际完成并验收）

2026-10-03用户确认迁移方案C。S2的systemd257、systemd-creds、OpenSSL已预检，
固定主机密钥文件、加密CA凭据、原吊销数据库和CRL递增编号已迁移并核对。
`migrate-root-crl-to-s2.sh`须CA持有者在Notebook通过真实sudo认证运行。
它先检查S2→S4受限发布通道，再冻结旧两个定时器，迁移原吊销库与编号，
仅用受保护管道经固定SSH传输密钥并在S2重新主机加密，不生成磁盘明文。
目标签发、发布及哈希读回通过后才启用目标定时器、禁用Notebook旧任务。
加密原件仍保留用于恢复，不能将目标暂存/程序存在说成迁移完成。

S4受限S2发布公钥已按用户继续执行授权安装，实际公开CRL8发布和哈希读回通过。
TrueNAS `/usr`只读，接收器采用现有root700目录中的
`/mnt/tank/backup/bin/archgpt-crl-receiver.py`，不改只读系统分区。
原authorized_keys备份在truenas_admin的`.local/state/archgpt-pki-publish-20261003/`。
强制命令已负向核验普通shell、TCP转发和私钥字段拒绝；仅允许公开文件接口。
`receive-root-crl.py`验证固定CA指纹、签名、时间、
CRL编号与同编号内容一致性；输入大小和总时限受限，只允许两项公开文件。
`publish-root-crl.py`在写之前保存私有receipt，结果未知时仅读哈希对账，不盲目重放；
认证/主机身份失败留下阻止自动重试的标记。原CA指纹、数据库、业务证书不变。

备份/失败：迁移检查点存在即拒绝重跑；激活前失败恢复原两个timer，目标暂存
须对账。激活结果不明时保持旧timer停止，先确认目标状态，防止双签；不得
因为失败而直接从旧编号重新签发。回迁须采用目标最新编号与吊销库。
用户已在Notebook通过真实sudo认证完成迁移。S2两服务Result=success/0，两个
timer enabled/active；Notebook两个旧timer disabled/inactive。加密凭据400/root。
初次签发第9版；在旧任务停用后另运行一次S2签发/发布，第10版独立完成，
NAS签名核验通过且SHA256与S2完全一致，有效至2026-10-10 11:06:23 UTC。
Windows当前用户已读回第10版；默认严格curl302/verify0。
Windows系统UAC认证后，现有ArchGPT-InternalCRL任务于2026-10-03 19:12:45 AWST
实际运行，LastTaskResult=0；只读签名匹配核验确认CurrentUser和LocalMachine均有第10版。
没有修改任务配置/权限或重启设备。原第8版缓存可能仍存在，不删除其他缓存或证书。
软件主机密钥保护不等于TPM/HSM，未声称加密物理介质或历史备份不可恢复。

以下为已执行的参考命令，检查点存在时禁止重跑：

```bash
sudo bash ~/dev/PanAI-FreeVPN/scripts/migrate-root-crl-to-s2.sh --confirm-migrate
```

成功输出不替代后续S2签发/分发、NAS签名编号、Windows严格访问及旧timer停用核验。

## SPARK01系统信任（2026-10-03实际完成）

SPARK01实际地址192.168.1.104，有线enP7s7采用manual静态地址。H3C已补
对应静态DHCP及静态ARP，其他绑定未变。此前默认内部HTTPS curl60/verify19，
同一固定指纹公开CA通过临时--cacert验证302/verify0，定位为信任链问题。
用户明确批准后，目标机真实sudo终端认证完成安装；只新增固定证书
`/usr/local/share/ca-certificates/archgpt-internal-root-2026.crt`（root/644），
刷新系统证书库，备份`/var/lib/panai-vpn-repair/20261003-spark01-ca-trust`。
独立读回安装证书与系统链接指纹均匹配既有CA；status.in和files.in默认
HTTPS均302/verify0，无-k、无临时CA参数。未重启设备/服务或改变网络。
这证明系统CA信任通过，不等于SPARK01全部VPN配置已与Spark02发布对齐。

## AKL复核

补查历史记忆得到专用管理密钥要求，使用既有 `freevpn_admin` 成功连接AKL。
实际Xray 26.7.28、配置测试退出0、服务active/enabled、NRestarts0，VLESS+REALITY
公网入口有认证，两个管理API仅回环监听；配置640/root:nogroup匹配nobody运行。
无失败服务。没有修改AKL配置或重启。此前默认密钥被拒不能当作管理入口不可用。
供应商采购信息与技术审查分开：IAD的Kuroit记录明确，不凭SSH密钥判断供应商。

参考：[Microsoft CRL存储与查询](https://learn.microsoft.com/en-us/windows/win32/seccrypto/certificate-revocation-list-semantics)、
[systemd凭据](https://github.com/systemd/systemd/blob/main/docs/CREDENTIALS.md)。
