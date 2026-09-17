#!/usr/bin/env python3
# PanAI-FreeVPN — Xray Reality VPN 运维与全平台接入工具
# Copyright (C) 2021 PanAI
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version. See <https://www.gnu.org/licenses/agpl-3.0.html>.
"""
PanAI-FreeVPN · archi-sub 自托管订阅聚合服务

把若干已 base64 编码的订阅内容(每个文件一份,内容为 vless 链接按行拼接后的
base64)按「不可猜测令牌 -> 文件」映射对外提供,可用作:
  - 合并订阅:一个令牌返回多节点(一个 URL 导入全部出口)
  - 单节点订阅:一个令牌返回一个节点

特点:
  - 仅响应 routes.json 中登记的精确令牌路径,其余一律 404(无目录列举)
  - 可选 TLS:存在 cert.pem/key.pem 时走 HTTPS,否则纯 HTTP(建议仅配合反代/隧道)
  - 不含任何机密:令牌与订阅内容均放在 ROUTES_DIR 下的数据文件(应 gitignore)

目录约定(默认 /opt/archi-sub):
  cert.pem, key.pem            可选,Let's Encrypt 全链 + 私钥
  routes/routes.json           {"<token>": "<filename>"}
  routes/<filename>            订阅内容(base64 文本)

环境变量:
  ARCHI_SUB_DIR   根目录(默认 /opt/archi-sub)
  ARCHI_SUB_PORT  监听端口(默认 2097)
  ARCHI_SUB_TITLE 订阅标题(默认 PanAI-FreeVPN)
"""
import http.server
import socketserver
import ssl
import os
import json
import base64

D = os.environ.get("ARCHI_SUB_DIR", "/opt/archi-sub")
PORT = int(os.environ.get("ARCHI_SUB_PORT", "2097"))
# 对外品牌 = Arch-GPT(内核 PanAI-FreeVPN 是不可见处的名字)。
# 2026-09-17 与 nginx 订阅口的 profile-title 统一。
TITLE = os.environ.get("ARCHI_SUB_TITLE", "Arch-GPT")
ROUTES_DIR = os.path.join(D, "routes")

# Profile-Title 头只能 latin-1,中文/非 ASCII 必须 base64 形式,否则连接会被重置
TITLE_HEADER = "base64:" + base64.b64encode(TITLE.encode()).decode()


def load_routes():
    with open(os.path.join(ROUTES_DIR, "routes.json"), encoding="utf-8") as f:
        return json.load(f)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        token = self.path.strip("/")
        fname = load_routes().get(token)
        path = os.path.join(ROUTES_DIR, fname) if fname else None
        if path and os.path.isfile(path):
            body = open(path, "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Profile-Title", TITLE_HEADER)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


def main():
    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("0.0.0.0", PORT), Handler)
    cert = os.path.join(D, "cert.pem")
    key = os.path.join(D, "key.pem")
    if os.path.exists(cert) and os.path.exists(key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
