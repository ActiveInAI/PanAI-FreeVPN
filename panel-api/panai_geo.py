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

# 查询结果的 schema 版本。**每次给 lookup() 加字段就要 +1。**
# 缓存按它判断要不要重查:不加版本号的话,新字段只对新出现的 IP 生效,
# 老 IP 永远停在旧结论上 —— 于是"精度提高了"这句话对现有账号全是假的。
# 2026-09-08 连着踩了两次:先加 net_type,缓存不重查;换成按 net_type 判,
# 紧接着加 lat/lon,又不重查了。用版本号才不会有第三次。
#   1 = country/cc/region/city/isp/as
#   2 = + net_type/mobile_nat/confidence/geo_reliable
#   3 = + lat/lon/geo_precision/coord_note/geo_sources
#   4 = + net_type 增加 proxy 一类(第三方 VPN/代理与机房分开)
#   5 = + carrier_idc 一类(运营商 IDC 段可能是企业专线,与真云厂商分开)
#   6 = + 两库省份冲突时改用省级质心(geo_precision=province)
#   7 = + ASN 机构名带城市时纠 ip2region 的市级漂移(深圳↔汕头)(city_src=asn-org)
#   8 = + isp_short(机构名砍掉公司注册地址;AS4134 的 "No.31,Jin-rong Street"
#       被当成位置显示了三个月,全国电信 IP 都长一个样)
SCHEMA = 8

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
            "hosting", "cloud", "vps", "data center", "datacenter",
            "kuroit", "it7", "bandwagon", "kiwivm", "quadranet", "psychz")
# 运营商自己的 IDC 段。**必须与真云厂商分开**,原因是实测发现的:
# 中国的企业宽带 / 机房专线经常就分配在 UNICOM-SHENZHEN-IDC、CT-DONGGUAN-IDC
# 这类段里 —— 也就是说这个段里既有云主机,也有公司办公专线。
#
# 2026-09-08 我把 "idc"/"server" 直接塞进 _DC_KEYS,结果 11 个账号被判成
# "跑在服务器上",其中包括总经理 —— 而群里明确说过"机房专线也可以",
# 那多半就是公司自己的专线。按这个结论去封号会封掉正常办公的人。
#
# 所以单列一类:它只是**可能**是服务器,不足以据此处置,只能提示 + 人工看。
_CARRIER_IDC_KEYS = ("-idc", "idc ", " idc", "idc-", "-server", "server ")
_EDU_KEYS = ("cernet", "education", "university", "academy", "cstnet", "cas ")
# 第三方 VPN / 代理 / 匿名网络的运营方。与"机房"分开一类,因为含义不同:
# 机房可能是公司自己的跳板机,而这些是**专门卖代理的**,出现在员工账号上
# 基本只有一种解释 —— 我们的服务正被经由另一层代理使用,或者反过来被转发出去。
_PROXY_KEYS = ("nordvpn", "expressvpn", "surfshark", "cyberghost", "privateinternet",
               "mullvad", "protonvpn", "proton ag", "windscribe", "ivpn",
               "tunnelbear", "hidemyass", "purevpn", "vyprvpn", "torguard",
               "astrill", "strongvpn", "zenmate", "hotspot shield", "anchorfree",
               "psiphon", "lantern", "shadowsocks", "v2ray", "trojan-go",
               "packethub", "datapacket", "flokinet", "njal.la", "1337",
               "privatelayer", "perfect privacy", "oxylabs", "brightdata",
               "luminati", "smartproxy", "soax", "iproyal", "packetstream",
               "proxyrack", "zenrows", "webshare",
               "tor exit", "tor-exit", "torservers", "relay")
# Tor 出口与公开代理常见的 ASN(可路由的、以匿名转发为业务)
_PROXY_AS = {
    60729,    # Zwiebelfreunde / Tor
    43350,    # NForce(大量 Tor 出口)
    4224,     # Calyx Institute
    53667,    # FranTech / BuyVM(大量代理)
    62744,    # Quintex Alliance(Tor)
    197422,   # Tetaneutral(Tor)
    208294,   # Markus Koch(Tor)
    205100,   # F3 Netze(Tor)
}

NET_MOBILE = "mobile"          # 移动蜂窝(运营商级 NAT,位置不可信)
NET_BROADBAND = "broadband"    # 固网宽带(位置相对可信)
NET_DATACENTER = "datacenter"  # 真云厂商 / 主机商机房
NET_CARRIER_IDC = "carrier_idc"  # 运营商 IDC 段(可能是企业专线,不足以据此处置)
NET_PROXY = "proxy"            # 第三方 VPN / 代理 / 匿名网络
NET_EDU = "edu"                # 教育科研网
NET_UNKNOWN = "unknown"

NET_LABEL = {NET_MOBILE: "移动蜂窝", NET_BROADBAND: "固网宽带",
             NET_DATACENTER: "云主机/主机商", NET_CARRIER_IDC: "运营商IDC段(可能是企业专线)",
             NET_PROXY: "第三方代理/VPN",
             NET_EDU: "教育科研网", NET_UNKNOWN: "未知网络"}

# 这两类出现在员工账号上,都意味着"账号不在人手里,在一台服务器上"。
# 判据要用它,而不是各处再写一遍集合 —— 写两遍必然漂移。
# 足以支撑"账号跑在服务器上"这个结论的两类。
# **运营商 IDC 段不在其中** —— 它同时装着云主机和企业专线,
# 用它下结论会误伤在公司专线上办公的人。
SERVER_SIDE = (NET_DATACENTER, NET_PROXY)


# 中国省级质心。**从生产数据推出来的,不是手写的。**
#
# 用途:中国大陆 IP 的坐标来自 DB-IP,而 DB-IP 的中国定位不可靠 ——
# 两库省份不一致时坐标必须丢弃,丢弃后就没有坐标可用于距离判定。
# 这张表是那种情况下的退路:按 ip2region 判定的省给一个省级坐标。
#
# 推导方法(scripts/build-province-centroid.py 可复算),七版才对,每一版都是被数据打回来的:
#   v1 只筛 DB-IP country=CN → 表里混进 California / England(两库连国家都不一致的行)
#   v2 河北/内蒙古/台湾的质心**正好等于北京** —— DB-IP 把 14.3%% 的中国 IP 兜底放在北京
#   v3 用"与北京的距离"剔兜底 → **误杀天津**(它离北京本来就 1.1°)
#   v4 改用离散度闸门 → 29/33,内蒙古台湾香港仍错
#   v5 改以 ip2region 定城市 → 河北对了,但吉林广西掉了
#   v6 发现**台湾香港在 DB-IP 里是 TW/HK 国家码**,前五版把它们的正确数据整批滤掉了;
#      同时中位数换成最大簇(DB-IP 的中国数据是双峰的,中位数落在两峰之间)
#   v7 加多城互证:同省三大城市的簇须互相在 6° 内 —— 一个省的三座主要城市
#      不可能相距 660km 还都对。互证只当闸门,坐标取代表城市(省会),
#      取三城中位会把江苏从南京挪到无锡。
#
# 34 个省级行政区进,33 个出。澳门只有 1 个样本,**就是没有,不编**。
# 精度是省级(±100~300km),只够支撑 300km 起判的"不可能旅行",
# 不能用来说"这个人在哪个区"。
PROVINCE_CENTROID = {
    "Anhui": (31.851, 117.245),
    "Beijing": (39.9236, 116.36),
    "Chongqing": (29.5657, 106.551),
    "Fujian": (26.0998, 119.297),
    "Gansu": (36.0584, 103.834),
    "Guangdong": (23.1317, 113.266),
    "Guangxi": (24.3255, 109.415),
    "Guizhou": (26.5982, 106.707),
    "Hainan": (20.029, 110.242),
    "Hebei": (38.036, 114.47),
    "Heilongjiang": (45.7452, 126.661),
    "Henan": (34.7657, 113.676),
    "Hong Kong": (22.3618, 114.133),
    "Hubei": (30.5617, 114.329),
    "Hunan": (28.1626, 112.983),
    "Inner Mongolia": (40.8415, 111.752),
    "Jiangsu": (32.0607, 118.763),
    "Jiangxi": (28.6785, 115.873),
    "Jilin": (43.895, 125.331),
    "Liaoning": (41.8357, 123.429),
    "Ningxia": (38.4712, 106.259),
    "Qinghai": (36.6209, 101.78),
    "Shaanxi": (34.2644, 108.947),
    "Shandong": (36.6518, 117.12),
    "Shanghai": (31.2304, 121.474),
    "Shanxi": (37.8706, 112.551),
    "Sichuan": (30.6509, 104.067),
    "Taiwan": (25.0423, 121.565),
    "Tianjin": (39.0851, 117.199),
    "Tibet": (29.6472, 91.1174),
    "Xinjiang": (43.7934, 87.6271),
    "Yunnan": (25.0226, 102.718),
    "Zhejiang": (30.2656, 120.154),
}
# 明确记下没有质心的,让下游知道"这里是真的没有",而不是查表漏了。
PROVINCE_NO_CENTROID = ("Macau",)


def classify_network(as_field, isp=""):
    """按 ASN 机构名判网络类型。返回 (类型, 是否运营商级NAT)。

    判定顺序是有讲究的,从最具体到最宽泛:

        代理商 → 机房 → 教育网 → 移动蜂窝 → 固网 → 未知

    · **代理商在机房之前**:很多代理商自己就租机房,机构名里同时带着
      "cloud/hosting"和自己的品牌。先判机房会把 NordVPN 归成普通云主机,
      而两者含义不同 —— 云主机可能是公司自己的跳板,代理商不是。
    · **机房在运营商之前**:运营商自家的云(CHINATELECOM-CTCLOUD、
      CHINA169 Unicom Cloud)两类关键词都含,判反了会把云主机放行成消费级宽带。
    """
    blob = ((as_field or "") + " " + (isp or "")).lower()
    if not blob.strip():
        return NET_UNKNOWN, False
    asn = 0
    m = re.match(r"as(\d+)", blob.strip())
    if m:
        asn = int(m.group(1))
    # 代理商要在机房**之前**判:很多代理商本身就租机房,机构名里常同时带着
    # "cloud/hosting"与自己的品牌名。先判机房就会把 NordVPN 归成普通云主机,
    # 而这两件事的含义不同 —— 云主机可能是公司自己的跳板,代理商不是。
    if asn in _PROXY_AS or any(k in blob for k in _PROXY_KEYS):
        return NET_PROXY, False
    if any(k in blob for k in _DC_KEYS):
        return NET_DATACENTER, False
    # 运营商 IDC 要在运营商关键词之前判,否则会被归成普通固网宽带,
    # 那样连"可能是服务器"这个提示都没有了。
    if any(k in blob for k in _CARRIER_IDC_KEYS):
        return NET_CARRIER_IDC, False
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
            # DB-IP City Lite 共 8 列:start,end,continent,country,stateprov,city,lat,lon。
            # 第 7、8 列的经纬度**一直就在源数据里**,只是从来没被存进索引 ——
            # 于是"不可能旅行"判据要 lat 才做,而本地库永远给不出 lat,
            # 这条判据对所有新 IP 实际上早就不工作了,只在 ip-api 时代的
            # 旧缓存条目上还会触发。存进来,它才真的能用。
            lat = p[6] if len(p) > 6 else ""
            lon = p[7] if len(p) > 7 else ""
            if lat in ("0", "0.0"):        # DB-IP 用 0,0 表示未知,不是几内亚湾
                lat = lon = ""
            rows.append((s, e, f"{p[3]}\t{p[4]}\t{p[5]}\t{lat}\t{lon}"))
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


# ---- ASN 机构名里的城市 → 中文市名(纠 ip2region 的市级漂移)----
# ip2region 对中国大陆同一 ASN 的地址块会把市判花:AS134774
# CHINANET-GUANGDONG-SHENZHEN-MAN(机构名直译"深圳城域网")名下,
# 113.84.136.140 被判"汕头"、183.39.99.14 被判"深圳" —— 同库同运营商,
# 市却裂成两个。而 ASN 机构名(IPtoASN,BGP 事实)明确写着 SHENZHEN。
# 于是:机构名显式带城市 token、且与 ip2region 的市在**同省内**不一致时,
# 以机构名的城市为准。只纠市、不改省;机构名不带城市 token(如通用的
# CHINANET-BACKBONE)就不动,ip2region 保留。省内限定=绝不跨省纠正,
# 避免拿 AS 的注册城市顶掉另一个省的真实位置。
# (city_cn, province_en) —— province_en 与 PROVINCE_EN 的取值一致。
_ORG_CITY = {
    "shenzhen": ("深圳市", "Guangdong"), "shenzen": ("深圳市", "Guangdong"),
    "guangzhou": ("广州市", "Guangdong"), "dongguan": ("东莞市", "Guangdong"),
    "foshan": ("佛山市", "Guangdong"), "zhuhai": ("珠海市", "Guangdong"),
    "huizhou": ("惠州市", "Guangdong"), "zhongshan": ("中山市", "Guangdong"),
    "jiangmen": ("江门市", "Guangdong"), "shantou": ("汕头市", "Guangdong"),
    "zhanjiang": ("湛江市", "Guangdong"), "maoming": ("茂名市", "Guangdong"),
    "zhaoqing": ("肇庆市", "Guangdong"), "meizhou": ("梅州市", "Guangdong"),
    "shanwei": ("汕尾市", "Guangdong"), "heyuan": ("河源市", "Guangdong"),
    "yangjiang": ("阳江市", "Guangdong"), "qingyuan": ("清远市", "Guangdong"),
    "chaozhou": ("潮州市", "Guangdong"), "jieyang": ("揭阳市", "Guangdong"),
    "yunfu": ("云浮市", "Guangdong"), "shaoguan": ("韶关市", "Guangdong"),
}
_ORG_CITY_RE = re.compile(r"\b(" + "|".join(sorted(_ORG_CITY, key=len, reverse=True)) + r")\b")


# ── 机构名清洗 ──────────────────────────────────────────────────────────
# IPtoASN 的机构名带着**公司注册地址**,而不是这个 IP 的位置:
#   AS4134 = "CHINANET-BACKBONE No.31,Jin-rong Street"
# 那是中国电信在北京金融街 31 号的注册地址,全国每一个电信 IP 都是这一串。
# 面板原来把它直接拼进「位置」列,于是广东的 IP 显示成 Jin-rong Street。
#
# 清洗只做两件确定的事:砍掉门牌号、砍掉逗号后的地址尾巴。
# **不做模糊猜测** —— 猜错的机构名会让运营商判错,而那是 net_type 的输入。
_ORG_ADDR_RE = re.compile(r"\s*(?:,|\bNo\.?\s*\d)", re.I)
# 三大运营商的 backbone 机构名对人不可读。只映射这几个确定的,其余原样留。
_ORG_ALIAS = (
    ("chinanet", "中国电信"), ("china telecom", "中国电信"),
    ("china169", "中国联通"), ("chinaunicom", "中国联通"),
    ("china unicom", "中国联通"), ("cncgroup", "中国联通"),
    ("cmnet", "中国移动"), ("china mobile", "中国移动"),
    ("chinamobile", "中国移动"), ("cmcc", "中国移动"),
    ("cernet", "教育网"), ("china broadcasting", "中国广电"),
)


def clean_org(org):
    """机构名 → 可读的运营商名。取不到回 None。

    注册地址必须砍掉:它是**公司登记地**,与 IP 所在地无关,留着会被当成位置读。
    """
    s = str(org or "").strip()
    if not s:
        return None
    low = s.lower()
    if 'tencent-net' in low:
        return '腾讯云'
    for key, name in _ORG_ALIAS:
        if key in low:
            return name
    s = _ORG_ADDR_RE.split(s, 1)[0].strip(" ,.-")
    return s or None


def _city_from_org(as_field, isp=""):
    """从 ASN 机构名里取显式城市 token → (中文市名, 省)。取不到回 (None, None)。"""
    blob = ((as_field or "") + " " + (isp or "")).lower()
    m = _ORG_CITY_RE.search(blob)
    if not m:
        return None, None
    return _ORG_CITY[m.group(1)]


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
           "isp": None, "as": None, "lat": None, "lon": None}
    dbip_region = None          # DB-IP 自己判的省,留着与 ip2region 交叉验证

    # 1. 国家与(境外)省市 + 经纬度:DB-IP
    if _city:
        r = _city.query(v)
        if r:
            f = (r.split("\t") + ["", "", "", "", ""])[:5]
            cc, region, city, lat, lon = f
            out["cc"] = cc or None
            out["region"] = region or None
            out["city"] = city or None
            dbip_region = region or None
            try:
                if lat and lon:
                    out["lat"], out["lon"] = float(lat), float(lon)
            except ValueError:
                pass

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
    # 给界面用的干净运营商名。原始 isp 保留不动 —— net_type 的判据依赖它,
    # 而判据要的是完整机构名(含 backbone 关键字),清洗过的反而匹配不上。
    out["isp_short"] = clean_org(out["isp"])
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

    # 3.5 市级纠偏:ASN 机构名显式带城市、且与当前市在同省内不一致 → 以机构名为准。
    # 只对中国大陆生效;省不一致不纠(注册城市 ≠ 所在省时宁可不动)。
    if out["cc"] == "CN":
        org_city, org_prov = _city_from_org(out["as"], out["isp"])
        if org_city and (out["region"] in (org_prov, None)) and out["city"] != org_city:
            out["city_drift"] = out["city"]          # 留痕:被纠掉的原市名(便于复核)
            out["city"] = org_city
            out["city_src"] = "asn-org"
            if out["region"] is None:
                out["region"] = org_prov
                out["region_src"] = out["region_src"] or "asn-org"

    if not out["country"]:
        out["country"] = CC_NAME.get(out["cc"] or "", out["cc"])

    # 中国大陆的坐标要**交叉验证**才能用。
    #
    # 坐标来自 DB-IP,而 DB-IP 的中国定位不可靠(它把 39.144.156.30 判成
    # "江苏 Qinhong",那是个不存在的地名;把奥克兰判成西西里)。
    # 城市名我们已经改用 ip2region 了,但坐标没有第二个来源可换 ——
    # 唯一诚实的做法是拿两家的**省**互相对一下:
    #   · 两家说的是同一个省 → DB-IP 至少定位到了对的省,坐标可用(市级精度);
    #   · 两家不一致        → DB-IP 定错了,它的坐标也就没有意义,丢掉。
    # 丢掉比留着强:一个错的坐标会算出错的距离,而错的距离会变成
    # "时速 69291km/h"这种没人会再看的告警。
    out["geo_sources"] = []
    if out["region_src"]:
        out["geo_sources"].append(out["region_src"])
    if out["lat"] is not None:
        out["geo_sources"].append("db-ip:coord")
    if out["cc"] == "CN" and out["lat"] is not None:
        if dbip_region and out["region"] and dbip_region != out["region"]:
            # 两库省份不一致 = DB-IP 定错了,它给的坐标随之作废。
            # 但直接留空会让"不可能旅行"对这类 IP 彻底失效(114.114.114.114
            # 就是这种情况:城市判得对是南京,坐标却被 DB-IP 放到了山东)。
            # 退路是按 **ip2region 判定的省**给一个省级质心 —— 那张表是从
            # 生产数据推出来并过了三道闸门的,不是手写的。
            cen = PROVINCE_CENTROID.get(out["region"])
            if cen:
                out["lat"], out["lon"] = cen
                out["coord_note"] = (
                    "DB-IP 判为 %s、ip2region 判为 %s,两家不一致;"
                    "已改用 %s 的省级质心(精度 ±100~300km)"
                    % (dbip_region, out["region"], out["region"]))
                out["geo_sources"] = [x for x in out["geo_sources"]
                                      if x != "db-ip:coord"] + ["province-centroid"]
                out["_province_coord"] = True
            else:
                out["lat"] = out["lon"] = None
                out["coord_note"] = (
                    "DB-IP 判为 %s、ip2region 判为 %s,两家不一致;"
                    "%s 无可信省级质心(样本过散),坐标不可用"
                    % (dbip_region, out["region"], out["region"]))
                out["geo_sources"] = [x for x in out["geo_sources"]
                                      if x != "db-ip:coord"]
        elif dbip_region and out["region"]:
            out["coord_note"] = "两家省份一致(%s),坐标按市级精度采信" % out["region"]
    out["geo_precision"] = ("province" if out.pop("_province_coord", False)
                            else ("city" if out["lat"] is not None else "none"))
    out["schema"] = SCHEMA

    # 位置可信度。距离类判据(不可能旅行)必须只在 geo_reliable 为真时才做 ——
    # 移动蜂窝的出口 IP 对应省级网关,同一个人一分钟内可以"从深圳跳到南京",
    # 而他根本没动。2026-09-07 主群里那条"时速 69291km/h"就是这么来的。
    if out["mobile_nat"]:
        out["confidence"] = "low"
        out["geo_note"] = "移动蜂窝(运营商级 NAT):城市仅供参考,位置不可用于距离判定"
    elif out["net_type"] in SERVER_SIDE:
        out["confidence"] = "medium"
        out["geo_note"] = ("第三方代理/VPN:位置是代理出口,与使用者无关"
                           if out["net_type"] == NET_PROXY else
                           "机房/云主机:位置是机房所在地,不代表使用者所在地")
    elif out["city"] and out["city_src"] == "ip2region":
        out["confidence"] = "high"
        out["geo_note"] = ""
    elif out["city"]:
        out["confidence"] = "medium"
        out["geo_note"] = ""
    else:
        out["confidence"] = "low"
        out["geo_note"] = "无城市数据"
    # geo_reliable 的含义收窄为:**这个位置能不能用来算距离**。
    # 因此它必须同时满足三条:可信度够、不是机房、而且**真的有坐标**。
    # 少了最后一条,判据会对着一堆 lat=None 的 IP 说"位置可信",
    # 而下游的距离计算根本跑不起来 —— 一个永远为真却永远不起作用的标志,
    # 比标错更难查。
    out["geo_reliable"] = bool(
        out["lat"] is not None
        and (out["confidence"] == "high"
             or (out["confidence"] == "medium" and out["net_type"] not in SERVER_SIDE)))
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "build":
        print(build(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None))
    else:
        for ip in sys.argv[1:] or ["114.114.114.114", "8.8.8.8"]:
            print(ip, lookup(ip))
