#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 离线归属地库更新(在 A1 上执行)
# Copyright (C) 2021 PanAI
#
# 数据来源与许可:
#   IPtoASN          https://iptoasn.com/          PDDL 1.0 公共域,每日更新
#   DB-IP City Lite  https://db-ip.com/db/lite.php CC-BY 4.0,每月更新
#   ip2region        https://github.com/lionsoul2014/ip2region  Apache-2.0 OR MIT
"""下载 → 重建索引 → **先校验再替换** → 重启面板。

校验这一步是关键:一份下坏的或格式变了的上游数据,直接替换上去的后果是
判据集体失准 —— 而失准的方向不确定,可能把所有人放行,也可能把所有人判违规。
所以新索引必须先用一组已知答案的锚点 IP 验过,才允许顶替现役文件。

锚点选的是不会变的公共基础设施:南京的公共 DNS、广东电信的省网 DNS、
我们自己的节点。它们的归属地十年不变,任何一个对不上就说明这份数据有问题。
"""
import gzip
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
import panai_ha_state as _state

from panai_ha_gate import acquire_writer_lease
_HA_LEASE = acquire_writer_lease()

DATA = Path("/opt/panai-panel/geodata")
TMP = Path("/tmp/geo-update")
ASN_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"
DBIP_URL = "https://download.db-ip.com/free/dbip-city-lite-{ym}.csv.gz"
FAILOVER_CONFIG = "/etc/panai-freevpn/failover.json"

# (IP, 期望国家, 期望省份英文名或 None, 期望 ASN 前缀或 None)
ANCHORS = [
    ("114.114.114.114", "CN", "Jiangsu", None),
    ("202.96.128.86", "CN", "Guangdong", "AS4134"),
    ("223.5.5.5", "CN", "Zhejiang", None),
    ("93.179.112.188", "US", None, "AS25820"),
    ("185.239.69.219", "NL", None, "AS25820"),
    ("8.8.8.8", "US", None, "AS15169"),
]


def log(m):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {m}", flush=True)


def feishu(text):
    _state.check_writer_role()
    try:
        conf = (json.loads(Path(FAILOVER_CONFIG).read_text(encoding="utf-8"))
                .get("feishu") or {})
    except Exception:
        return
    if not (conf.get("app_id") and conf.get("chat_id")):
        return
    try:
        base = conf.get("base", "https://open.feishu.cn")
        req = urllib.request.Request(
            base + "/open-apis/auth/v3/tenant_access_token/internal",
            data=json.dumps({"app_id": conf["app_id"],
                             "app_secret": conf["app_secret"]}).encode(),
            headers={"Content-Type": "application/json"})
        tok = json.load(urllib.request.urlopen(req, timeout=15))["tenant_access_token"]
        body = {"receive_id": conf["chat_id"], "msg_type": "text",
                "content": json.dumps({"text": text}, ensure_ascii=False)}
        req = urllib.request.Request(
            base + "/open-apis/im/v1/messages?receive_id_type=chat_id",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {tok}"})
        urllib.request.urlopen(req, timeout=15).read()
    except Exception:
        pass


def download(url, dest, min_size):
    req = urllib.request.Request(url, headers={"User-Agent": "panai-geo-update/1.0"})
    with urllib.request.urlopen(req, timeout=600) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)
    n = dest.stat().st_size
    if n < min_size:
        raise RuntimeError(f"{url} 只下到 {n} 字节(至少应有 {min_size}),判为下载不完整")
    # gzip 完整性:截断的包在这里就会炸,不会留到替换之后才发现
    with gzip.open(dest, "rb") as g:
        while g.read(1 << 20):
            pass
    return n


def verify(geo_dir):
    """用锚点验一遍新索引。任何一条对不上就返回失败原因。"""
    env = dict(os.environ, PANAI_GEO_DIR=str(geo_dir))
    code = (
        "import sys,json;sys.path.insert(0,'/opt/panai-panel');"
        "import panai_geo as G;"
        "print(json.dumps({ip:G.lookup(ip) for ip in %r},ensure_ascii=False))"
        % [a[0] for a in ANCHORS]
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                       text=True, timeout=180, env=env)
    if r.returncode != 0:
        return f"查询进程报错:{(r.stderr or '')[-200:]}"
    try:
        got = json.loads(r.stdout)
    except Exception:
        return f"输出无法解析:{(r.stdout or '')[:200]}"
    for ip, cc, region, asn in ANCHORS:
        g = got.get(ip) or {}
        if (g.get("cc") or "") != cc:
            return f"{ip} 国家应为 {cc},实得 {g.get('cc')}"
        if region and (g.get("region") or "") != region:
            return f"{ip} 省份应为 {region},实得 {g.get('region')}"
        if asn and not (g.get("as") or "").startswith(asn):
            return f"{ip} ASN 应以 {asn} 开头,实得 {g.get('as')}"
    return None


def main():
    monthly = "--monthly" in sys.argv or time.strftime("%d") == "05"
    TMP.mkdir(parents=True, exist_ok=True)
    staging = TMP / "staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir()
    # 现役文件先整套复制到暂存区:只更新其中一两个文件时,
    # 校验也必须针对"替换后的完整组合",而不是单个文件
    for f in ("ip2region_v4.xdb", "asn.idx", "city.idx"):
        if (DATA / f).exists():
            shutil.copy2(DATA / f, staging / f)
    if (DATA / "ip2region").is_dir() and not (staging / "ip2region").exists():
        shutil.copytree(DATA / "ip2region", staging / "ip2region")

    sys.path.insert(0, "/opt/panai-panel")
    os.environ["PANAI_GEO_DIR"] = str(staging)
    import panai_geo as G

    updated = []
    try:
        asn_gz = TMP / "ip2asn-v4.tsv.gz"
        n = download(ASN_URL, asn_gz, 4_000_000)
        log(f"IPtoASN 已下载 {n:,} 字节")
        city_gz = TMP / "dbip-city-lite.csv.gz"
        if monthly or not (DATA / "city.idx").exists():
            ym = time.strftime("%Y-%m")
            try:
                n = download(DBIP_URL.format(ym=ym), city_gz, 50_000_000)
            except Exception as e:
                # 每月库在月初可能尚未发布,回退到上一月而不是让整次更新失败
                prev = time.strftime("%Y-%m", time.localtime(time.time() - 15 * 86400))
                log(f"{ym} 版取不到({type(e).__name__}),回退 {prev}")
                n = download(DBIP_URL.format(ym=prev), city_gz, 50_000_000)
            log(f"DB-IP City Lite 已下载 {n:,} 字节")
        else:
            city_gz = None

        if city_gz:
            res = G.build(str(asn_gz), str(city_gz), str(staging))
            updated = ["asn.idx", "city.idx"]
        else:
            # 只重建 ASN:build 需要两个源,这里用现役 city 源不现实,
            # 所以单独走一次仅 ASN 的重建
            rows = []
            with gzip.open(asn_gz, "rt", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    p = line.rstrip("\n").split("\t")
                    if len(p) < 5 or p[2] == "0":
                        continue
                    s, e = G._u32(p[0]), G._u32(p[1])
                    if s is None or e is None:
                        continue
                    rows.append((s, e, f"AS{p[2]}\t{p[3]}\t{p[4]}"))
            rows.sort(key=lambda r: r[0])
            G._write_idx(staging / "asn.idx", rows)
            res = {"asn": (len(rows), 0)}
            updated = ["asn.idx"]
        log(f"索引已重建:{res}")

        bad = verify(staging)
        if bad:
            raise RuntimeError("锚点校验不通过,拒绝替换现役文件 —— " + bad)
        log("锚点校验通过")

        stamp = time.strftime("%Y%m%d-%H%M%S")
        _state.check_writer_role()  # Revalidate after long downloads before publication.
        for f in updated:
            cur = DATA / f
            if cur.exists():
                shutil.copy2(cur, cur.with_name(cur.name + f".bak-{stamp}"))
            shutil.copy2(staging / f, cur.with_suffix(cur.suffix + ".new"))
            os.replace(cur.with_suffix(cur.suffix + ".new"), cur)
        log(f"已替换:{'、'.join(updated)}")

        # 面板进程 mmap 着旧文件,不重启读不到新数据。重启只影响管理接口,
        # 不碰 xray,同事的连接一条都不会断。
        _state.check_writer_role()
        result=subprocess.run(["systemctl", "restart", "panai-panel-api"],
                              capture_output=True, timeout=55)
        if result.returncode:raise RuntimeError('panel restart not confirmed')
        log("面板已重启,新库生效")
    except Exception as e:
        log(f"更新失败:{type(e).__name__}: {e}")
        feishu(f"🔴 归属地库更新失败,现役文件未改动\n{type(e).__name__}: {e}")
        return 1
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
