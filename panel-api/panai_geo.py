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
import sys
from pathlib import Path

DATA = Path(os.environ.get("PANAI_GEO_DIR", "/opt/panai-panel/geodata"))
XDB = DATA / "ip2region_v4.xdb"
ASN_IDX = DATA / "asn.idx"
CITY_IDX = DATA / "city.idx"

_ip2r = None
_asn = None
_city = None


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

    # 3. 中国大陆的省/市改用 ip2region —— 只覆盖这两项,不动国家与运营商
    if out["cc"] == "CN" and _ip2r:
        try:
            seg = (_ip2r.search(ip) or "").split("|")
        except Exception:
            seg = []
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
            if g[2]:
                out["city"] = g[2]

    if not out["country"]:
        out["country"] = CC_NAME.get(out["cc"] or "", out["cc"])
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        print(build(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None))
    else:
        for ip in sys.argv[1:] or ["114.114.114.114", "8.8.8.8"]:
            print(ip, lookup(ip))
