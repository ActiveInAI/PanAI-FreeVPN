"""Read-only provider traffic and billing cycles."""
import calendar
import datetime
import json
import os
import re
import subprocess
import time
from pathlib import Path


def _vnstat_quota_gb(conf):
    """配额换算成**十进制 GB**,与 used 的 /1e9 对齐。

    Kuroit 面板上写的 "GB" 其实是 GiB:NZL 显示 "3072 GB",而 3072-142.56=2929.44
    又被它显示成 "2.86 TB"(2929.44/1024)。照抄那个 3072 填进 quota_gb,就变成
    十进制的用量去比二进制的配额,差 2^30/10^9 = 7.37%。

    所以单位要在配置里说清楚,而不是靠填的人记得换算:
      quota_gib —— 直接抄厂商面板上的数(Kuroit 这类)
      quota_gb  —— 真·十进制来源
    两个都给就拒绝(双事实源),宁可这台没有配额来源也不要悄悄用错那个。
    """
    gib, gb = conf.get("quota_gib"), conf.get("quota_gb")
    if gib and gb:
        return None
    if gib:
        return float(gib) * 2 ** 30 / 1e9
    return float(gb) if gb else None


def _vnstat_cycle_start(cycle_day, today):
    """本计费周期的起始日。cycle_day=16、今天 9/20 → 9/16;今天 9/5 → 8/16。

    月份长短不一:cycle_day=31 在 9 月没有对应日,取该月最后一天。
    """
    day = min(int(cycle_day), calendar.monthrange(today.year, today.month)[1])
    start = today.replace(day=day)
    if start > today:
        y, m = (today.year, today.month - 1) if today.month > 1 else (today.year - 1, 12)
        start = datetime.date(y, m, min(int(cycle_day), calendar.monthrange(y, m)[1]))
    return start


def fetch_vnstat(node, key):
    """无厂商 API 的节点:SSH 读 vnstat 当期用量(十进制 GB,rx+tx 合计)。

    配了 cycle_day 就按**计费周期**切窗(日粒度求和),否则读月桶。

    厂商按开通日周年计费:NZL 是 3 号、Ashburn 是 16 号。NZL 上这件事一直是对的,
    但对在节点侧 —— /etc/vnstat.conf 里设了 `MonthRotate 3`,vnstat 的月桶
    本来就在 3 号翻滚(实测:月桶 153.26GB = 按 9/3 起求和,而按 9/1 起是 194.45GB)。

    问题是这个事实只存在于那台机器的配置文件里,面板这边看不见。节点重建一次、
    MonthRotate 回到默认的 1,月桶就变成自然月,而面板不会有任何察觉 ——
    数字照样返回,只是错了半个月。Ashburn 16 号计费,全新部署默认就是这个状态。

    所以按**日桶**求和:日桶不受 MonthRotate 影响,周期写在面板配置里,
    节点重建丢不掉。代价是要自己处理覆盖不足,见下面的 fail-closed。
    """
    conf = node.get("vnstat") or {}
    quota = _vnstat_quota_gb(conf)
    if not quota:
        return None
    iface = conf.get("iface", "ens3")
    cycle_day = conf.get("cycle_day")
    mode = "d" if cycle_day else "m"
    try:
        r = subprocess.run(
            ["ssh", "-i", key, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
             "-o", "ConnectTimeout=8", f"root@{node['address']}",
             f"vnstat -i {iface} --json {mode}"],
            capture_output=True, text=True, timeout=30)
        data = json.loads(r.stdout)
        iface_data = data["interfaces"][0]
        buckets = iface_data["traffic"]["day" if cycle_day else "month"]
        created = (iface_data.get("created") or {}).get("date")
    except Exception:
        return None
    if not buckets:
        return None

    details = {}
    if not cycle_day:
        cur = buckets[-1]
        period = f"{cur['date']['year']}-{cur['date']['month']:02d}"
        used = (cur.get("rx", 0) + cur.get("tx", 0)) / 1e9
        if conf.get("baseline_period") == period:
            used += conf.get("baseline_gb", 0)
    else:
        today = datetime.date.today()
        start = _vnstat_cycle_start(cycle_day, today)
        def _d(b):
            return datetime.date(b["date"]["year"], b["date"]["month"], b["date"]["day"])
        # 日数据够不够覆盖整个周期。覆盖不到起点会**少算**,而少算会让保留线
        # 在该动手的时候不动手 —— 危险的那一侧,必须显式失败。
        #
        # 但"够不到起点"有两种成因,含义相反,不能混为一谈:
        #   · 接口在周期开始**之后**才创建 —— 之前这台机器还不存在/没在服务,
        #     没有任何流量可漏,手上这些天就是全部,求和是完整的。
        #     新节点必然落在这一类:vnstat 库建于开服当天,而周期起点在它之前。
        #     一律拒绝的话,新节点要空等一整个计费周期才有读数 —— 恰恰是它
        #     最可能跑飞的那个月里,保留线什么都保护不了。
        #   · 接口**更早就在**,数据是被 vnstat 保留策略裁掉的 —— 真的少算,失败。
        #
        # 判据用 vnstat 自报的接口创建日,不是"有几天数据"。
        if _d(buckets[0]) > start:
            if not (created and datetime.date(created["year"], created["month"],
                                              created["day"]) >= start):
                return None
        window = [b for b in buckets if _d(b) >= start]
        rx = sum(b.get("rx", 0) for b in window)
        tx = sum(b.get("tx", 0) for b in window)
        used = (rx + tx) / 1e9
        following = (start.replace(day=1) + datetime.timedelta(days=32)).replace(day=1)
        next_day = min(int(cycle_day), calendar.monthrange(following.year, following.month)[1])
        details = {"cycle_start": start.isoformat(), "next_cycle": following.replace(day=next_day).isoformat(),
                   "rx_gb": round(rx / 1e9, 2), "tx_gb": round(tx / 1e9, 2)}
    return {"used_gb": round(used, 1), "quota_gb": round(float(quota), 1),
            "remaining_gb": round(float(quota) - used, 1), **details}


def _kiwi_cycle(provider, next_reset, now):
    """Estimate the preceding monthly boundary. Keep provider billing totals independent."""
    try:
        reset = datetime.datetime.fromtimestamp(int(next_reset), datetime.timezone.utc)
    except (ValueError, OverflowError, OSError, TypeError):
        return {}
    if not now < reset.timestamp() <= now + 32 * 86400:
        return {}
    previous = reset.replace(day=1) - datetime.timedelta(days=1)
    start = previous.replace(day=min(reset.day, previous.day))
    if start.timestamp() > now:
        return {"next_cycle": reset.date().isoformat()}
    details = {"cycle_start": start.date().isoformat(), "next_cycle": reset.date().isoformat()}
    try:
        # Directional data is optional. Never turn a partial series into a billing total.
        rows = provider._call("getRawUsageStats")["data"]
        samples = sorted((int(r["timestamp"]), int(r["network_in_bytes"]), int(r["network_out_bytes"]))
                         for r in rows if start.timestamp() <= int(r["timestamp"]) <= now)
        if not samples or samples[0][0] - start.timestamp() > 1800 or now - samples[-1][0] > 1800:
            return details
        if any(not 0 < b[0] - a[0] <= 1800 for a, b in zip(samples, samples[1:])):
            return details
        if any(min(rx, tx) < 0 for _, rx, tx in samples):
            return details
        details.update(rx_gb=round(sum(x[1] for x in samples) / 1e9, 2),
                       tx_gb=round(sum(x[2] for x in samples) / 1e9, 2))
    except Exception:
        # The provider exception can contain URL parameters. Do not expose it.
        pass
    return details


def _kuroit_read(path, token):
    """GET only. Never forward the header to redirects or environment proxies."""
    import http.client
    conn = http.client.HTTPSConnection('console.webpillar.co.uk', timeout=8)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json"})
        reply = conn.getresponse()
        if reply.status != 200:
            raise ConnectionError(reply.status)
        raw = reply.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("oversize response")
        return json.loads(raw)
    finally:
        conn.close()


def _kuroit_file(path):
    import stat
    if (path.parent.resolve() != path.parent or path.parent.stat().st_uid != os.getuid()
            or path.parent.stat().st_mode & 0o022):
        raise ValueError("untrusted directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 16384):
            raise ValueError("unsafe provider settings")
        return stream.read(16385).decode().strip()


def _kuroit_customer(node, credential, get):
    """Fetch the documented end-user server resource. Never follow response URLs."""
    import math
    try:
        bearer = _kuroit_file(credential)
        if not re.fullmatch(r'[!-~]{1,4096}', bearer):
            raise ValueError
    except (OSError, ValueError):
        return {'api_status': 'configuration_error'}

    def matches(server):
        addresses = server['network']['primary']['ipv4']
        return any(a['address'] == node['address'] for a in addresses)

    try:
        candidates = []
        pages = None
        for page in range(1, 11):
            listing = get('/api/server?results=20&page=' + str(page), bearer)
            if (listing['current_page'] != page or type(listing['last_page']) is not int
                    or not page <= listing['last_page'] <= 10 or not isinstance(listing['data'], list)):
                raise ValueError
            if pages is not None and pages != listing['last_page']:
                raise ValueError
            pages = listing['last_page']
            candidates.extend(s['id'] for s in listing['data'] if matches(s))
            if page == pages:
                break
        if len(candidates) != 1 or not re.fullmatch(r'[a-zA-Z0-9_-]{1,96}', candidates[0]):
            raise ValueError
        server = get('/api/server/' + candidates[0] + '?state=true', bearer)['data']
        if server['id'] != candidates[0] or not matches(server):
            raise ValueError
        period = server['currentMonthlyPeriod']
        start, end = [datetime.datetime.fromisoformat(period[k].replace('Z', '+00:00'))
                      for k in ('start', 'end')]
        if not start <= datetime.datetime.now(datetime.timezone.utc) <= end:
            raise ValueError
        traffic = server['state']['network']['primary']['traffic']
        rx, tx, total = [traffic[k] for k in ('rx', 'tx', 'total')]
        if any(type(x) is not int or x < 0 for x in (rx, tx, total)) or rx + tx != total:
            raise ValueError
        limit = server['network']['primary'].get('limit')
        if limit is None:
            limit = _vnstat_quota_gb(node.get('vnstat') or {})
            quota_source = 'plan'
        else:
            quota_source = 'kuroit'
            # Customer API returns a decimal GB label, while state counters are bytes.
            if isinstance(limit, str):
                match = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)(?:[ \t]*GB)?', limit.strip())
                if not match:
                    raise ValueError
                limit = match.group(1)
        if isinstance(limit, bool) or not math.isfinite(float(limit)) or float(limit) <= 0:
            raise ValueError
        used = total / 1e9
        return dict(api_status='verified', source='kuroit', quota_source=quota_source,
                    used_gb=round(used,1), quota_gb=round(float(limit),1),
                    remaining_gb=round(max(0,float(limit)-used),1),
                    rx_gb=round(rx/1e9,2), tx_gb=round(tx/1e9,2),
                    cycle_start=start.date().isoformat(),
                    next_cycle=(end + datetime.timedelta(seconds=1)).date().isoformat())
    except ConnectionError as exc:
        status = {401:'access_denied',403:'access_denied',404:'instance_denied',
                  429:'rate_limited',503:'service_unavailable'}.get(exc.args[0] if exc.args else None)
        return {'api_status': status or 'unavailable'}
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError, IndexError):
        return {'api_status': 'invalid_response'}
    except Exception:
        return {'api_status': 'unavailable'}


def _kuroit_traffic(node, root=Path('/etc/panai-providers'), get=_kuroit_read):
    """Use only the customer API path and response mapping confirmed by the operator."""
    import math
    profile = root / 'kuroit-api.json'
    if not os.path.lexists(profile):
        credential = root/'kuroit-api.token'
        if not os.path.lexists(credential):
            return {'api_status': 'not_configured'}
        return _kuroit_customer(node, credential, get)
    try:
        config = json.loads(_kuroit_file(profile))
        if set(config) != {'path', 'fields', 'unit', 'nodes'}:
            raise ValueError
        server = str(config['nodes'][node['code']])
        if (not re.fullmatch('[1-9][0-9]{0,18}', server)
                or list(map(str, config['nodes'].values())).count(server) != 1):
            raise ValueError
        path = config['path']
        if path.count('{id}') != 1 or not re.fullmatch(r'/api/(?:[a-zA-Z0-9_-]+/)*\{id\}(?:/[a-zA-Z0-9_-]+)*/?', path):
            raise ValueError
        fields = config['fields']
        if not {'id','used','quota'} <= set(fields) <= {'id','used','quota','rx','tx','start','next'}:
            raise ValueError
        if not all(re.fullmatch(r'[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*', p) for p in fields.values()):
            raise ValueError
        scale = {'bytes': 1e-9, 'MiB': 2**20/1e9, 'GiB': 2**30/1e9, 'GB': 1}[config['unit']]
        bearer = _kuroit_file(root/'kuroit-api.token')
        if not re.fullmatch(r'[!-~]{1,4096}', bearer):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {'api_status': 'configuration_error'}
    try:
        result = get(path.replace('{id}',server), bearer)
    except ConnectionError as exc:
        status = {401:'access_denied',403:'access_denied',429:'rate_limited'}.get(exc.args[0] if exc.args else None)
        return {'api_status': status or 'unavailable'}
    except Exception:
        return {'api_status': 'unavailable'}

    def field(name):
        value = result
        for part in fields[name].split('.'):
            value = value[int(part)] if isinstance(value, list) else value[part]
        return value

    def quantity(name):
        raw = field(name)
        number = float(raw) * scale
        if isinstance(raw, bool) or not math.isfinite(number) or number < 0:
            raise ValueError
        return number
    try:
        if str(field('id')) != server:
            raise ValueError
        quota, used = quantity('quota'), quantity('used')
        if quota <= 0:
            raise ValueError
        row = dict(api_status='verified', source='kuroit', used_gb=round(used, 1),
                   quota_gb=round(quota, 1), remaining_gb=round(max(0, quota-used), 1))
        if 'rx' in fields and 'tx' in fields:
            row.update(rx_gb=round(quantity('rx'),2), tx_gb=round(quantity('tx'),2))
        if 'start' in fields and 'next' in fields:
            start, end = [datetime.date.fromisoformat(field(k)) for k in ('start','next')]
            if not start <= datetime.datetime.now(datetime.timezone.utc).date() < end:
                raise ValueError
            row.update(cycle_start=start.isoformat(), next_cycle=end.isoformat())
        return row
    except (KeyError, ValueError, TypeError, OverflowError, IndexError):
        return {'api_status': 'invalid_response'}
