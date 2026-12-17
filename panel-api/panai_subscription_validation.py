# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent validation of the complete subscription artifact before publication."""
from urllib.parse import parse_qs, urlparse
from panai_transport import descriptor, delivery_paths, H3_HOST, H3_PATH


def require(ok, message):
    if not ok:
        raise ValueError(message)


def expected_query(node):
    query = {"encryption": node["encryption"]}
    if descriptor(node) is not None:
        query.update(security="tls", sni=H3_HOST, alpn="h3", type="xhttp",
                     host=H3_HOST, path=H3_PATH, mode="packet-up")
    else:
        query.update(security="reality", sni=node["sni"], fp=node.get("fp", "chrome"),
                     pbk=node["pbk"], sid=node["sid"], type="tcp")
    return {key: [value] for key, value in query.items()}


def expected_stream(node):
    if descriptor(node) is not None:
        return {"network": "xhttp", "security": "tls",
                "tlsSettings": {"serverName": H3_HOST, "alpn": ["h3"]},
                "xhttpSettings": {"host": H3_HOST, "path": H3_PATH, "mode": "packet-up"}}
    return {"network": "tcp", "security": "reality", "realitySettings": {
        "serverName": node["sni"], "fingerprint": node.get("fp", "chrome"),
        "publicKey": node["pbk"], "shortId": node["sid"]}}


def unique_nodes(nodes):
    by_code = {node["code"]: node for node in nodes}
    endpoints = {(node["address"], int(node["port"]), expected_query(node)["type"][0]) for node in nodes}
    require(len(by_code) == len(nodes), "duplicate expected node code")
    require(len(endpoints) == len(nodes), "duplicate expected endpoint")
    return by_code


def validate_links(links, uid, nodes):
    nodes = delivery_paths(nodes)
    unique_nodes(nodes)
    expected = {(node["address"], int(node["port"]), expected_query(node)["type"][0]): node for node in nodes}
    require(len(links) == len(nodes), "subscription link count mismatch")
    seen = set()
    for link in links:
        parsed = urlparse(link)
        require(parsed.scheme == "vless" and parsed.username == uid
                and parsed.password is None and not parsed.path and not parsed.params,
                "subscription identity or URI structure mismatch")
        endpoint = parsed.hostname, parsed.port, parse_qs(parsed.query).get("type", [""])[0]
        require(endpoint in expected and endpoint not in seen, "subscription endpoint mismatch")
        require(parse_qs(parsed.query, keep_blank_values=True) == expected_query(expected[endpoint]),
                "subscription transport or encryption mismatch")
        seen.add(endpoint)
    require(seen == set(expected), "subscription endpoint set mismatch")


def validate_config(conf, uid, nodes):
    fallback = [n for n in nodes if "reality_fallback_port" in n]
    nodes = delivery_paths(nodes)
    expected = unique_nodes(nodes)
    all_out = conf.get("outbounds", [])
    all_tags = [item.get("tag") for item in all_out]
    require(all(isinstance(tag, str) for tag in all_tags) and len(set(all_tags)) == len(all_tags),
            "duplicate or invalid outbound tag")
    outbounds = [item for item in all_out if item.get("protocol") == "vless"]
    require(len(outbounds) == len(nodes), "VLESS outbound count mismatch")
    if any(o["tag"].startswith("vision-") for o in outbounds):
        primary = ["vision-"+n["code"] for n in fallback]
        backup = ["xhttp-"+n["code"] for n in fallback]
        require(len(primary)*2==len(nodes) and [o["tag"] for o in outbounds]==primary+backup,
                "Vision path inventory mismatch")
        for o in outbounds:
            vision = o["tag"].startswith("vision-")
            code = o["tag"].split("-",1)[1]
            node = expected[("tcp-" if vision else "")+code]
            stream = expected_stream(node)
            user = dict(id=uid,encryption=node["encryption"])
            if vision:
                stream["network"]="raw"
                user["flow"]="xtls-rprx-vision"
            require(o["settings"]=={"vnext":[dict(address=node["address"],port=10443 if vision else int(node["port"]),users=[user])]}
                    and o["streamSettings"]==stream, "Vision transport or account mismatch")
        require(conf["observatory"]["subjectSelector"]==primary+backup and
                conf["routing"]["balancers"]==[
                    dict(tag="auto",selector=primary,fallbackTag="retry-xhttp",strategy=dict(type="leastPing")),
                    dict(tag="xhttp-only",selector=backup,fallbackTag="block",strategy=dict(type="leastPing"))]
                and conf["routing"]["rules"][0]==dict(type="field",inboundTag=["retry-only"],balancerTag="xhttp-only")
                and conf["routing"]["rules"][-1].get("balancerTag")=="auto"
                and all_out[-3:]==[dict(protocol="loopback",tag="retry-xhttp",settings=dict(inboundTag="retry-only")),
                                    dict(protocol="freedom",tag="direct",settings={}),dict(protocol="blackhole",tag="block",settings={})],
                "invalid priority routing")
        return
    require({item["tag"] for item in outbounds} == set(expected), "VLESS outbound tag set mismatch")
    reality_keys = []
    for outbound in outbounds:
        node = expected[outbound["tag"]]
        require(outbound.get("settings") == {"vnext": [{"address": node["address"],
            "port": int(node["port"]), "users": [{"id": uid, "encryption": node["encryption"]}]}]},
            "VLESS identity, endpoint or encryption mismatch")
        require(outbound.get("streamSettings") == expected_stream(node), "VLESS transport mismatch")
        if descriptor(node) is None:
            reality_keys.append((node["pbk"], node["sid"]))
    require(len(set(reality_keys)) == len(reality_keys), "Reality keys are not isolated")
    balancers = conf.get("routing", {}).get("balancers", [])
    require(len(balancers) == 1, "balancer count mismatch")
    balancer = balancers[0]
    require(balancer.get("tag") == "auto" and balancer.get("strategy") == {"type": "leastPing"},
            "balancer identity or strategy mismatch")
    if fallback:
        require(balancer.get("fallbackTag") in {"tcp-" + n["code"] for n in fallback},
                "fallback must use an authorized transport")
    else:
        require("fallbackTag" not in balancer, "unexpected fallback")
    for selector in (balancer.get("selector"), conf.get("observatory", {}).get("subjectSelector")):
        require(isinstance(selector, list) and all(isinstance(tag, str) for tag in selector)
                and len(selector) == len(expected) and set(selector) == set(expected),
                "selector set mismatch")


def validate_inventory(files, json_files, expected_json):
    names = {item.name for item in files}
    require({item.name for item in json_files} == set(expected_json), "generated xray-config set mismatch")
    require(all(name[:-5] in names for name in expected_json), "generated orphan xray-config")
