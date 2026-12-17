# 部署流程

本文档描述 PanAI-FreeVPN 的生产部署步骤。公开仓库只提供工具与模板，不包含真实生产凭证。

## 1. VPS 侧

### 1.1 基础加固

1. 使用最小化 Linux 发行版。
2. 禁用密码 SSH 登录，使用密钥登录。
3. 配置防火墙，只开放必要端口。
4. 安装系统更新。
5. 配置时间同步。
6. 准备日志轮转和备份目录。

### 1.2 安装 Xray-core

服务端和本机主代理已验证使用 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。
服务端自检按该版本逐台比对。客户端最低兼容版本仍为 `26.3.27`。

仓库中的脱敏运维文档保留生成时的节点数据。当前运行版本请查看面板的「内核 / 协议」页。

生产升级前先在备用节点验证配置和服务状态。

```bash
xray run -test -c /etc/xray/config.json
systemctl restart xray
systemctl status xray --no-pager
```

> 一键脚本：全新 Ubuntu 22.04/24.04 VPS 上可用 `scripts/deploy-reality-node.sh`
> 自动完成 1.2–1.4（安装 Xray-core、开 BBR、运行时生成 UUID/Reality 密钥/shortId、
> 写入并校验 443 Reality 入站、启动服务、打印 `vless://` 链接）。脚本不含任何硬编码
> 凭据，产出的链接/私钥请勿提交公开仓库。
>
> ```bash
> NODE_LABEL=USA-LAX-A1 sudo bash scripts/deploy-reality-node.sh
> ```

### 1.3 配置 VLESS Reality

服务端入站建议保持：

- 协议：VLESS
- 传输：TCP
- 安全层：Reality
- flow：`xtls-rprx-vision`
- fingerprint：`chrome`
- 入站端口：生产端口先不在公开仓库固定，按 VPS 配置执行

生产配置必须保存在私有环境，不提交到公开仓库。

### 1.4 验证

从客户端验证：

```bash
curl -fsS --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
curl -fsS --proxy http://127.0.0.1:10809 https://www.google.com/generate_204
```

### 1.5 远程自动部署（厂商 API + 返佣）

把 1.2–1.4 的「重装 → 部署 → 出 vless」全自动化，由 `src/deploy-remote.py` 编排，
供应商驱动在 `src/providers.py`（Registry over Enum：每家一个 `@register` 驱动）。

商业闭环：本产品不直接收费，靠 VPS 返佣变现。

> **买机器走返佣链接（搬瓦工 BandwagonHost）：**
> <https://bandwagonhost.com/aff.php?aff=81547>

第一个驱动 = 搬瓦工 / KiwiVM。**KiwiVM API 只能管已有机器（重装/重启/查信息），
不能 API 开机** —— 所以「买」这步必须经上面返佣链接人工下单，API 仅接管「重装 → 部署」。
凭据 = `veid` + `api_key`（KiwiVM 控制面板可查、可重置）；重装时厂商临时生成的 root 密码
是用完即抛的瞬时值，不落库。

```bash
# 离线演练（不触网、不动机器）
python3 src/deploy-remote.py --provider kiwivm --node-code USA-LAX-A1 \
    --label "美国 洛杉矶" --country US --dry-run

# 真跑（凭据走环境变量，避免落命令行历史；需 paramiko）
pip install --upgrade paramiko
KIWIVM_VEID=... KIWIVM_API_KEY=... \
python3 src/deploy-remote.py --provider kiwivm --node-code USA-LAX-A1 \
    --label "美国 洛杉矶" --country US --register
```

> 注：安装后脚本平铺在 `~/.local/share/panai-freevpn/`，`deploy-reality-node.sh` 不在其中，
> 此时用 `--deploy-script <路径>` 指向脚本。KiwiVM 的 JSON 字段名（`rootpassword` /
> `ssh_port` / `ip_addresses`）按 64clouds API 编写，**首次接真号需校验一次**再投产。

### 1.6 网页端一键部署（面板 + 9009 后端 handler）

面板（`panel/`）节点页有「自动部署新节点」卡片：买机器（返佣链接）→ 填 VEID/API key →
一键部署。前端只「发起」，POST 同源 `/deploy/kiwivm`；真正的 SSH 出站部署由后端执行。

后端参考实现：`server/deploy-api-handler.py`（FastAPI，薄壳调 `src/deploy-remote.py`）。

```bash
# 9009 后端机器上
pip install fastapi uvicorn paramiko
export PANAI_DEPLOY_KEYS="<允许部署的 admin uuid，逗号分隔>"   # 未配置=一律拒绝
python3 server/deploy-api-handler.py        # 默认 127.0.0.1:9009
```

鉴权：请求头 `Hiddify-API-Key` 必须在 `PANAI_DEPLOY_KEYS` 白名单内（默认安全：不配置即全拒）。
此端点能重装任意 VPS，**只能挂在面板反代之后 + HTTPS，严禁公网裸放**。

面板同源反代（nginx 示例，与既有 `/api/v2` 同套路）：

```nginx
location /deploy/ {
    proxy_pass http://127.0.0.1:9009;
    proxy_read_timeout 1800s;   # 重装+部署可达数分钟
    proxy_set_header Host $host;
}
```

契约为**异步任务**：`POST /deploy/kiwivm` 立即入队返 `{job_id, status:"queued"}`，前端轮询
`GET /deploy/status/{job_id}` 至 `status:"done"`。避免同步长连接被代理超时 / 关页丢任务。
（任务存储为进程内内存，真生产宜换持久队列 + 多 worker。）

## 2. Linux 客户端 / 运维端

### 2.1 安装用户态文件

```bash
git clone https://github.com/ActiveInAI/PanAI-FreeVPN.git
cd PanAI-FreeVPN
./install.sh
```

### 2.2 准备 Xray 本机配置

把私有 Xray 配置放在：

```text
/etc/xray-client/config.json
```

要求：

- 保留本机 SOCKS `10808`
- 保留本机 HTTP `10809`
- 自动入口使用 `socks-auto`、`http-auto`
- 节点出站使用 `proxy-{city}` 或 `proxy-{node-code}`

### 2.3 启动服务

```bash
systemctl status xray-client --no-pager
systemctl restart xray-client
vpn-status
```

## 3. TUN / 路由层

TUN 层用于接管系统流量。生产环境可以使用 sing-box 作为外围 TUN 路由层，但主代理仍是 Xray。

建议：

- TUN 接口名：`panai-freevpn`
- 国内直连：国内 IP/域名直连
- 国外代理：转发到 Xray `10808/10809`
- DNS：DoH 或可信 DNS，上游配置由生产环境决定
- strict route：开启，降低多网卡和 DNS 泄漏风险

注意：

- TUN 需要 root 权限或 systemd 服务。
- 不要改动 Xray 本机 `10808/10809`。
- 不要在未验证时切换生产 Reality 入站端口。

## 4. 新增节点

节点代码规则：

```text
国家 ISO-3166 alpha-3 + IATA 城市代码 + A序号
```

示例：

- `USA-LAX-A1`
- `NZL-AKL-A1`
- `SGP-SIN-A1`
- `JPN-NRT-A1`

托盘新增节点流程：

1. 打开托盘。
2. 点击“新增节点并导出 HTML”。
3. 填写节点代码、城市、IP、端口、服务商、面板 URL、订阅 URL。
4. 粘贴完整 VLESS Reality 链接。
5. 选择是否写入本机 Xray。
6. 选择本地 HTML 模板。
7. 生成新版 HTML 文档。
8. 可选：接入成功后立即切换到新节点。

### 4.1 自托管合并订阅(archi-sub)

`archi-sub` 是一个极简自托管订阅聚合服务,可把多个节点的 `vless` 链接聚合成
一个订阅 URL(一次导入全部出口),也可为每个节点提供独立订阅。适合节点分散在
不同服务器、各自 3x-ui 端口冲突无法合并的场景。

组成:

- `src/archi-sub-server.py` —— 服务进程,按 `routes.json` 的「令牌 → 内容文件」
  映射对外提供订阅;存在 `cert.pem/key.pem` 时自动走 HTTPS。
- `scripts/archi-sub.service` —— systemd 单元模板。
- `examples/archi-sub-routes.example.json` —— 路由映射示例(占位令牌)。

部署要点:

1. 把 `src/archi-sub-server.py` 放到 `/opt/archi-sub/server.py`。
2. 在 `/opt/archi-sub/routes/` 下放 `routes.json` 和各 `*.b64` 内容文件
   (内容为 `vless` 链接按行拼接后的 base64)。这些文件含真实凭据,**必须
   gitignore,切勿提交**。
3. HTTPS:用 acme.sh / certbot 为订阅子域签 Let's Encrypt 证书,安装到
   `/opt/archi-sub/{cert.pem,key.pem}`(reloadcmd 重启 `archi-sub`)。
4. `systemctl enable --now archi-sub`,放行订阅端口(默认 2097)。

> 安全:HTTP 响应头(如 `Profile-Title`)只能 latin-1,含中文必须用 `base64:`
> 前缀形式,否则连接会被重置。

## 5. Windows / Android 用户分发

### Windows

推荐兼容 v2rayN。Windows 不把成员二维码作为 V2RayTUN 单节点二维码使用；成员二维码是订阅 URL。

- 版本参考：`v2rayN 7.21.3+`
- 发布页：<https://github.com/2dust/v2rayN/releases>
- 导入方式：`订阅` → `订阅设置` → 添加成员订阅链接 → `更新订阅`。
- 导入后更新内置 Xray core，再做延迟测试和出口 IP 检查。
- V2RayTUN Windows 若扫码后连接失败，先切到 v2rayN；不要为兼容旧客户端降低服务端加密。

### Android

推荐兼容 v2rayNG：

- 版本参考：`v2rayNG 2.1.7`
- 发布页：<https://github.com/2dust/v2rayNG/releases>
- 支持本地 SOCKS、动态端口、基于进程包名的路由、Xray TUN 场景下的可选出站别名。

### HarmonyOS（鸿蒙）

先看系统版本（设置 → 关于本机）：

- **鸿蒙 4 及更早（基于 AOSP，有 Android 版本号）**：与 Android 相同，侧载
  `v2rayNG` / `Hiddify` APK 即可。华为无 GMS 不影响 Reality 客户端。
- **纯血鸿蒙 HarmonyOS NEXT / 5（无 Android 兼容，装不了 APK）**：
  - 纯血鸿蒙系统级 VPN 仅支持 IKEv2/L2TP 等标准协议，**不支持 VLESS Reality**，
    因此必须走客户端。
  - 经华为兼容层运行安卓 VLESS 客户端：**出境易**（面向海外 App，下载即用）或
    **卓易通 / GBox**（安卓运行时）里安装并运行 `v2rayNG`，导入订阅。
  - 海外 App（WhatsApp 等）同样经「出境易」安装；其推送依赖 microG，需给
    出境易 / GBox 开启**自启动 + 关联启动**并把**电池优化设为忽略**，否则收不到通知。
  - 若有原生鸿蒙 Reality 客户端（应用市场可先搜），优先用原生。

## 6. 发布前检查

每次公开发布前运行：

```bash
./scripts/scan-secrets.sh
```

确认没有生产凭证后再提交。
