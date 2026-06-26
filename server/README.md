# server/ — 自研后端（9009）参考实现

本目录是**面板后端**的参考实现，部署在服务器（生产为 `93:/opt/panai-panel`，端口 9009），
不随桌面 `install.sh` 安装。

## deploy-api-handler.py — 自动部署端点（异步任务）

面板前端「自动部署新节点」卡片走异步：

| 端点 | 作用 |
|---|---|
| `POST /deploy/kiwivm` | 校验入参 → 入队 → 起后台线程，立即返 `{job_id, status:"queued"}`（202）。非法入参 400。|
| `GET /deploy/status/{job_id}` | 查任务状态：`{status: queued\|running\|done, ok?, vless?, log?, error?}`；`done` 即终态。未知 id → 404。|
| `GET /deploy/health` | 探活 + 报告 deploy-remote.py 是否就位。|

任务体调 `../src/deploy-remote.py`：「KiwiVM 重装 → SSH 推 `deploy-reality-node.sh` → 抓 `vless://`」。

> 部署耗时数分钟，故用异步：避免同步长连接被代理超时 / 关页丢任务。任务存储为**进程内内存**
> （重启即失、单机），真生产宜换持久队列（Redis/DB）+ 多 worker。

```bash
pip install -r server/requirements.txt
export PANAI_DEPLOY_KEYS="<允许部署的 admin uuid，逗号分隔>"   # 未配置=一律拒绝
python3 server/deploy-api-handler.py        # 默认 127.0.0.1:9009

# 离线自测（不触网、不起服务）
python3 server/deploy-api-handler.py --selftest
```

环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `PANAI_DEPLOY_KEYS` | （空=全拒） | 允许部署的 `Hiddify-API-Key` 白名单，逗号分隔 |
| `DEPLOY_REMOTE_SCRIPT` | `../src/deploy-remote.py` | 编排器路径（9009 上文件布局不同则覆盖） |
| `DEPLOY_PYTHON` | 当前解释器 | 跑编排器的 python（需能 `import paramiko`） |
| `DEPLOY_API_HOST` / `DEPLOY_API_PORT` | `127.0.0.1` / `9009` | 监听地址 |

安全：此端点能重装任意 VPS，**只能挂在面板反代之后 + HTTPS，严禁公网裸放**；
鉴权默认安全（不配置白名单即全拒）；凭据走子进程环境变量、不进 argv、不写日志。

反代见 `docs/DEPLOYMENT.md` §1.6。
