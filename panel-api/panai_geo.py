#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# PanAI-FreeVPN — 本地离线归属地查询(替代 ip-api 外部接口)
# Copyright (C) 2021 PanAI
#
# 数据来源与许可(均为离线库,同事的 IP 不再外发第三方):
#   中国大陆省/市  ip2region  https://github.com/lionsoul2014/ip2region
#                            Apache-2.0 OR MIT
#   ASN / 机构     IPtoASN    https://iptoasn.com/
#                            PDDL 1.0 公共域(Open Data Commons)
#   境外城市       DB-IP City Lite  https://db-ip.com/db/lite.php
#                            CC-BY 4.0 —— 按许可要求须在产品中署名 DB-IP
"""换掉 http://ip-api.com/batch 的三个理由,按重要性排:

1. 同事的真实 IP 正在以**明文 HTTP**全量发往境外第三方。这是隐私问题,
   不是精度问题,而且它一直在发生。
2. 中国大陆城市判得不准:实测 114.114.114.114(公认南京)被 ip-api 与
   db-ip 双双判到济南;你们的办公 IP 三家给了珠海/广州越秀/深圳三个答案。
   ip2region 把南京判对了。
3. 外部接口有速率限制、会超时、会改字段 —— 判据依赖一个随时可能变的
   外部服务,是把处置权交给了别人。

分工的理由:
  · 中国大陆的城市,只有中国的库判得准 —— 交给 ip2region;
  · 但 ip2region 没有 ASN,且把腾讯云的 IP 标成"中国电信",
    「外网登录」判据会因此失效 —— ASN 交给 IPtoASN(BGP 路由表,权威事实);
  · ip2region 的境外数据不可靠(把奥克兰判成西西里)—— 境外交给 DB-IP。

三者都是"取长",不是"叠加"。
"""
import array
import bisect
import csv
import gzip
import io
import ipaddress
import os
import re
import sys
from pathlib import Path

DATA = Path(os.environ.get("PANAI_GEO_DIR", "/opt/panai-panel/geodata"))
XDB = DATA / "ip2region_v4.xdb"
ASN_IDX = DATA / "asn.idx"
CITY_IDX = DATA / "city.idx"

_ip2r = None
_asn = None
_city = None

# ── 网络类型判定 ─────────────────────────────────────────────────────────
# 判"这是不是本人在用"靠的不是城市,是**网络类型**。
# 一个深圳电信的固网 IP 与一个深圳腾讯云的机房 IP,城市完全相同,
# 含义天差地别:后者说明账号跑在服务器上,而不是在人手里。
#
# 判定只看 ASN 机构名。不看 ip2region 的运营商字段 —— 它把腾讯云标成
# "中国电信",正是这个字段让「外网登录」判据长期失效。
_MOBILE_KEYS = ("cmnet", "china mobile", "chinamobile", "cmcc",
                "unicom-mobile", "china unicom.*mobile", "chinanet.*mobile")
# 移动蜂窝的 ASN(大陆三家的移动业务)。命中即视为运营商级 NAT:
# 成千上万人共用一个出口,IP 对应的是**省级网关**而不是任何一个基站。
_MOBILE_AS = {
    9808, 56040, 56041, 56042, 56044, 56046, 56047, 56048,  # 中国移动各省
    24547, 24445, 56045, 132525,                             # 移动其它
    9800, 4837,                                              # 联通(含移动业务)
    56081, 56083, 56086, 56087, 56088, 56089, 56090,         # 移动
    137872, 139080, 140105,
}
_TELECOM_KEYS = ("chinanet", "china telecom", "chinatelecom", "china169",
                 "cncgroup", "unicom", "chinaunicom", "tietong", "chinatietong")
# 机房 / 云 / 主机商。这一类出现在员工账号上,基本等于"账号跑在服务器上"。
_DC_KEYS = ("tencent", "alibaba", "aliyun", "huawei cloud", "ucloud", "kingsoft",
            "baidu", "amazon", "aws", "google", "microsoft", "azure", "digitalocean",
            "linode", "vultr", "ovh", "hetzner", "choopa", "contabo", "leaseweb",
            "colocation", "colocrossing", "datacamp", "m247", "cogent", "gtt",
            "hosting", "server", "cloud", "vps", "idc", "data center", "datacenter",
            "kuroit", "it7", "bandwagon", "kiwivm", "quadranet", "psychz")
_EDU_KEYS = ("cernet", "education", "university", "academy", "cstnet", "cas ")

NET_MOBILE = "mobile"          # 移动蜂窝(运营商级 NAT,位置不可信)
NET_BROADBAND = "broadband"    # 固网宽带(位置相对可信)
NET_DATACENTER = "datacenter"  # 机房 / 云主机
NET_EDU = "edu"                # 教育科研网
NET_UNKNOWN = "unknown"

NET_LABEL = {NET_MOBILE: "移动蜂窝", NET_BROADBAND: "固网宽带",
             NET_DATACENTER: "机房/云主机", NET_EDU: "教育科研网",
             NET_UNKNOWN: "未知网络"}


def classify_network(as_field, isp=""):
    """按 ASN 机构名判网络类型。返回 (类型, 是否运营商级NAT)。

    顺序有讲究:机房关键词要在运营商关键词**之前**判。
    "TENCENT-NET-AP Shenzhen Tencent Computer Systems" 里既没有 chinanet,
    但很多云厂商的机构名里确实带着母公司的运营商字样,先判机房才不会漏。
    """
    blob = ((as_field or "") + " " + (isp or "")).lower()
    if not blob.strip():
        return NET_UNKNOWN, False
    asn = 0
    m = re.match(r"as(\d+)", blob.strip())
    if m:
        asn = int(m.group(1))
    if any(k in blob for k in _DC_KEYS):
        return NET_DATACENTER, False
    if any(k in blob for k in _EDU_KEYS):
        return NET_EDU, False
    if asn in _MOBILE_AS or any(re.search(k, blob) for k in _MOBILE_KEYS):
        # 移动蜂窝 = 运营商级 NAT。城市判定不可信,距离类判据必须回避 ——
        # 否则会得到"一分钟内从深圳到南京、时速 69291km/h"这种告警,
        # 而人根本没动,动的是 NAT 出口。
        return NET_MOBILE, True
    if any(k in blob for k in _TELECOM_KEYS):
        return NET_BROADBAND, False
    return NET_UNKNOWN, False


def _u32(ip):
    try:
        v = int(ipaddress.IPv4Address(ip))
        return v
    except Exception:
        return None


# ── 索引文件格式 ────────────────────────────────────────────────────────
# 自定义紧凑格式而不是直接吃 CSV/TSV:790 万行 CSV 每次启动解析要十几秒,
# 而这个模块在面板进程里常驻,启动代价必须接近零。
#   magic 8B | n uint32 | strtab_len uint32
#   starts  n×uint32 | ends n×uint32 | soff n×uint32
#   strtab  bytes(以 \0 分隔的去重字符串)
MAGIC = b"PANAIGE2"
U32 = 4          # 显式 4 字节。array('L') 在 64 位 Linux 是 8 字节 ——
                 # 用它会让索引凭空胀一倍(city.idx 曾因此到 91MB)


def _write_idx(path, rows):
    """rows: 可迭代的 (start_u32, end_u32, payload_str),须按 start 升序。

    布局:MAGIC(8) | n(4) | strtab_len(4) | starts(4n) | ends(4n) | soff(4n) | strtab
    字符串去重后存一份,索引里只放偏移 —— 同一条"CN\t广东省\t深圳市"被上万个
    IP 段共用,存一次就够。
    """
    starts, ends, soff = array.array("I"), array.array("I"), array.array("I")
    strtab = io.BytesIO()
    seen = {}
    for s, e, payload in rows:
        off = seen.get(payload)
        if off is None:
            off = strtab.tell()
            strtab.write(payload.encode("utf-8") + b"\0")
            seen[payload] = off
        starts.append(s)
        ends.append(e)
        soff.append(off)
    blob = strtab.getvalue()
    assert starts.itemsize == U32
    with open(path, "wb") as f:
        f.write(MAGIC)
        f.write(len(starts).to_bytes(4, "little"))
        f.write(len(blob).to_bytes(4, "little"))
        for a in (starts, ends, soff):
            f.write(a.tobytes())
        f.write(blob)
    return len(starts), len(blob)


class Idx:
    """mmap 打开的只读索引。

    不把索引读进进程内存:A1 只有 2GB,面板本身才 48MB,再驻留几十兆索引
    是不划算的。mmap 之后由页缓存负责,常驻内存接近零,查得多了自然热。
    """

    __slots__ = ("mm", "n", "b_starts", "b_ends", "b_soff", "b_str")

    def __init__(self, path):
        import mmap
        f = open(path, "rb")
        self.mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        f.close()
        if self.mm[:8] != MAGIC:
            raise ValueError(f"{path} 不是本模块生成的索引(或版本不符)")
        self.n = int.from_bytes(self.mm[8:12], "little")
        self.b_starts = 16
        self.b_ends = self.b_starts + self.n * U32
        self.b_soff = self.b_ends + self.n * U32
        self.b_str = self.b_soff + self.n * U32

    def _u(self, base, i):
        o = base + i * U32
        return int.from_bytes(self.mm[o:o + U32], "little")

    def query(self, v):
        lo, hi = 0, self.n - 1
        while lo <= hi:
            mid = (lo + hi) >> 1
            if v < self._u(self.b_starts, mid):
                hi = mid - 1
            elif v > self._u(self.b_ends, mid):
                lo = mid + 1
            else:
                o = self.b_str + self._u(self.b_soff, mid)
                end = self.mm.find(b"\0", o)
                return self.mm[o:end].decode("utf-8", "ignore")
        return None


# ── 构建 ────────────────────────────────────────────────────────────────
def build(asn_tsv_gz, city_csv_gz, out_dir=None):
    out = Path(out_dir or DATA)
    out.mkdir(parents=True, exist_ok=True)

    rows = []
    with gzip.open(asn_tsv_gz, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5:
                continue
            s, e = _u32(p[0]), _u32(p[1])
            if s is None or e is None or p[2] == "0":
                continue          # asn=0 表示未路由,留着只会污染判据
            rows.append((s, e, f"AS{p[2]}\t{p[3]}\t{p[4]}"))
    rows.sort(key=lambda r: r[0])
    n1, s1 = _write_idx(out / "asn.idx", rows)

    rows = []
    with gzip.open(city_csv_gz, "rt", encoding="utf-8", errors="ignore") as f:
        for p in csv.reader(f):
            if len(p) < 6 or ":" in p[0]:
                continue          # 跳过 IPv6:节点与客户端目前全是 IPv4
            # 中国大陆的行也要留:国家判定只能靠它。ip2region 只接管
            # 中国大陆的省/市,不负责"这个 IP 是不是中国的"
            s, e = _u32(p[0]), _u32(p[1])
            if s is None or e is None:
                continue
            rows.append((s, e, f"{p[3]}\t{p[4]}\t{p[5]}"))
    rows.sort(key=lambda r: r[0])
    n2, s2 = _write_idx(out / "city.idx", rows)
    return {"asn": (n1, s1), "city": (n2, s2)}


# ── 查询 ────────────────────────────────────────────────────────────────
def _load():
    global _ip2r, _asn, _city
    if _asn is None and ASN_IDX.is_file():
        _asn = Idx(ASN_IDX)
    if _city is None and CITY_IDX.is_file():
        _city = Idx(CITY_IDX)
    if _ip2r is None and XDB.is_file():
        sys.path.insert(0, str(DATA))
        from ip2region import searcher as S, util
        _ip2r = S.new_with_vector_index(
            util.IPv4, str(XDB), util.load_vector_index_from_file(str(XDB)))


# ip2region 返回中文省名(广东省),而全系统的判据、配置、既有告警都用英文
# 省名(Guangdong)。不归一的后果不是报错,是"位置查得更准了,判据却全错" ——
# 实测未归一时 185 条判定翻转,广东省内的登录会被判成异地登录。
# 只归一省级(固定 34 个,可穷举);城市保留中文,判据不看城市,而中文对人更有用。
PROVINCE_EN = {
    "北京市": "Beijing", "天津市": "Tianjin", "河北省": "Hebei", "山西省": "Shanxi",
    "内蒙古自治区": "Inner Mongolia", "辽宁省": "Liaoning", "吉林省": "Jilin",
    "黑龙江省": "Heilongjiang", "上海市": "Shanghai", "江苏省": "Jiangsu",
    "浙江省": "Zhejiang", "安徽省": "Anhui", "福建省": "Fujian", "江西省": "Jiangxi",
    "山东省": "Shandong", "河南省": "Henan", "湖北省": "Hubei", "湖南省": "Hunan",
    "广东省": "Guangdong", "广西壮族自治区": "Guangxi", "海南省": "Hainan",
    "重庆市": "Chongqing", "四川省": "Sichuan", "贵州省": "Guizhou",
    "云南省": "Yunnan", "西藏自治区": "Tibet", "陕西省": "Shaanxi",
    "甘肃省": "Gansu", "青海省": "Qinghai", "宁夏回族自治区": "Ningxia",
    "新疆维吾尔自治区": "Xinjiang", "台湾省": "Taiwan",
    "香港特别行政区": "Hong Kong", "澳门特别行政区": "Macau",
}

CC_NAME = {"CN": "China", "US": "United States", "NL": "Netherlands",
           "NZ": "New Zealand", "AU": "Australia", "TH": "Thailand",
           "HK": "Hong Kong", "SG": "Singapore", "JP": "Japan", "TW": "Taiwan"}


def lookup(ip):
    """回 {country, cc, region, city, isp, as} —— 字段与原 ip-api 结果同名,
    上层判据一行都不用改。查不到的字段留 None,不猜。

    三个数据源的分工必须严格,混用会出错:
      cc / country  只认 DB-IP。**不能用 IPtoASN 的国家字段** —— 那是
                    AS 的注册国而不是 IP 的所在国:IT7NET 注册在加拿大但
                    机器在洛杉矶,Kuroit 注册在印度但机器在奥克兰,
                    114.114.114.114 的 AS 注册在美国但 IP 在南京。
      region / city 中国大陆用 ip2region(它准),其余用 DB-IP。
      isp / as      只认 IPtoASN 的机构名。**不用 ip2region 的运营商字段**
                    有两个原因:一是它返回中文(电信/联通/移动),而判据的
                    关键词是英文,一换就全不匹配;二是它把腾讯云的 IP 标成
                    "中国电信",会让「外网登录」判据彻底失效 —— 而 ASN
                    机构名是 TENCENT-NET-AP,一眼就能认出是云主机。
    """
    v = _u32(ip)
    if v is None:
        return None
    _load()
    out = {"country": None, "cc": None, "region": None, "city": None,
           "isp": None, "as": None}

    # 1. 国家与(境外)省市:DB-IP
    if _city:
        r = _city.query(v)
        if r:
            cc, region, city = (r.split("\t") + ["", ""])[:3]
            out["cc"] = cc or None
            out["region"] = region or None
            out["city"] = city or None

    # 2. 运营商与 ASN:IPtoASN(BGP 路由表的事实)
    if _asn:
        r = _asn.query(v)
        if r:
            asn, _as_cc, org = (r.split("\t") + ["", ""])[:3]
            out["as"] = f"{asn} {org}".strip()
            out["isp"] = org or None

    # 2.5 网络类型。判"是不是本人在用"靠的是这个,不是城市。
    out["net_type"], out["mobile_nat"] = classify_network(out["as"], out["isp"])
    out["net_label"] = NET_LABEL.get(out["net_type"], out["net_type"])
    out["region_src"] = "db-ip" if out["region"] else None
    out["city_src"] = "db-ip" if out["city"] else None

    # 3. 中国大陆的省/市改用 ip2region —— 只覆盖这两项,不动国家与运营商
    if out["cc"] == "CN" and _ip2r:
        try:
            seg = (_ip2r.search(ip) or "").split("|")
        except Exception:
            seg = []
        # ip2region 对某些中国 IP 只给 "中国|0|0|移动|CN" —— 省市都是 0。
        # 原先这种情况会**保留 DB-IP 填的中国省市**,而这个模块的开篇就写着
        # DB-IP 的中国数据不可靠。实测 39.144.156.30 因此被报成"江苏 Qinhong",
        # 那是个不存在的地名,却会作为事实进入告警与画像。
        # 所以:中国大陆 IP 一旦交给 ip2region,DB-IP 的省市就**必须让位** ——
        # ip2region 说不知道,那就是不知道,不能拿一个已知不可靠的答案顶上。
        if len(seg) >= 3:
            if seg[1] in ("0", ""):
                out["region"], out["region_src"] = None, None
            if seg[2] in ("0", ""):
                out["city"], out["city_src"] = None, None
        if len(seg) >= 3:
            g = [None if x in ("0", "") else x for x in seg]
            if g[0]:
                out["country"] = g[0]
            if g[1]:
                # 归一到英文:判据与既有配置都用英文省名。
                # 库里省名写法不统一(既有"广东省"也有"广西"),所以先按原样查,
                # 查不到再去掉行政区后缀重查 —— 只做后缀归一,不做模糊匹配,
                # 匹配不上就原样保留,宁可显示中文也不要张冠李戴。
                r = g[1]
                if r not in PROVINCE_EN:
                    base = r
                    for suf in ("维吾尔自治区", "壮族自治区", "回族自治区",
                                "特别行政区", "自治区", "省", "市"):
                        if base.endswith(suf):
                            base = base[: -len(suf)]
                            break
                    r = next((v for k, v in PROVINCE_EN.items()
                              if k.startswith(base)), r)
                else:
                    r = PROVINCE_EN[r]
                out["region"] = r
                out["region_src"] = "ip2region"
            if g[2]:
                out["city"] = g[2]
                out["city_src"] = "ip2region"

    if not out["country"]:
        out["country"] = CC_NAME.get(out["cc"] or "", out["cc"])

    # 位置可信度。距离类判据(不可能旅行)必须只在 geo_reliable 为真时才做 ——
    # 移动蜂窝的出口 IP 对应省级网关,同一个人一分钟内可以"从深圳跳到南京",
    # 而他根本没动。2026-09-07 主群里那条"时速 69291km/h"就是这么来的。
    if out["mobile_nat"]:
        out["confidence"] = "low"
        out["geo_note"] = "移动蜂窝(运营商级 NAT):城市仅供参考,位置不可用于距离判定"
    elif out["net_type"] == NET_DATACENTER:
        out["confidence"] = "medium"
        out["geo_note"] = "机房/云主机:位置是机房所在地,不代表使用者所在地"
    elif out["city"] and out["city_src"] == "ip2region":
        out["confidence"] = "high"
        out["geo_note"] = ""
    elif out["city"]:
        out["confidence"] = "medium"
        out["geo_note"] = ""
    else:
        out["confidence"] = "low"
        out["geo_note"] = "无城市数据"
    out["geo_reliable"] = (out["confidence"] == "high"
                           or (out["confidence"] == "medium"
                               and out["net_type"] != NET_DATACENTER))
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        print(build(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None))
    else:
        for ip in sys.argv[1:] or ["114.114.114.114", "8.8.8.8"]:
            print(ip, lookup(ip))
