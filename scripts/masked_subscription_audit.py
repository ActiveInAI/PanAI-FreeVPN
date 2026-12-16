# SPDX-License-Identifier: AGPL-3.0-or-later
"""Render Nginx audit selectors from protected values in memory.

The main log is inherited by both subscription servers. Keep it for other
accounts. Select the masked format only for an exact subscription path.
No secure_link check is used as an access decision.
"""
import base64
import hashlib
import re


def _selector(path):
    # Nginx secure_link_md5 accepts a URL-safe base64 MD5 digest.
    value = hashlib.md5(b'panai-audit-path-v1:' + path, usedforsecurity=False).digest()
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def render(uid, token):
    if not re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', uid):
        raise ValueError('invalid audit identity')
    if not re.fullmatch(r'[A-Za-z0-9_-]{16,128}', token):
        raise ValueError('invalid subscription path')
    ref = 'pa1_' + hashlib.sha256(uid.encode('ascii')).hexdigest()
    path = b'/' + token.encode('ascii')
    common = r'''# Generated from the protected subscription inventory.
map $uri $panai_audit_selector {
    default @LINK@;
    ~\.json$ @JSON@;
}
map $uri $panai_audit_suffix {
    default "";
    ~\.json$ .json;
}
map $secure_link $panai_audit_regular {
    default 1;
    1 0;
}
map "$secure_link:$request_method" $panai_audit_write {
    default 0;
    "1:GET" 1;
    "1:HEAD" 1;
}
map $http_user_agent $panai_audit_client {
    default "-";
    ~*v2rayNG v2rayNG;
    ~*v2rayN v2rayN;
    ~*v2raytun/android v2raytun/android;
    ~*v2raytun/ios v2raytun/ios;
    ~*v2raytun/windows v2raytun/windows;
    ~*v2raytun/macos v2raytun/macos;
    ~*hiddify Hiddify;
    ~*shadowrocket Shadowrocket;
    ~*streisand Streisand;
    ~*sing-box sing-box;
    ~*ClashMetaForAndroid ClashMetaForAndroid;
    ~*clash-verge clash-verge;
    ~*ClashX ClashX;
    ~*FlClash FlClash;
    ~*clash Clash;
    ~*mihomo mihomo;
    ~*stash Stash;
    ~*surge Surge;
    ~*karing Karing;
    ~*nekobox NekoBox;
    ~*^SFA/ SFA;
    ~*^SFI/ SFI;
    ~*^SFM/ SFM;
    ~*^Mozilla Mozilla;
    ~*^curl curl;
    ~*^Wget Wget;
    ~*^okhttp okhttp;
}
log_format panai_masked_sub 'PANAI-AUDIT/1 $remote_addr - - [$time_local] '
    '"$request_method /@REF@$panai_audit_suffix HTTP/1.1" $status $body_bytes_sent "-" "$panai_audit_client"';
'''
    server = '''    secure_link $panai_audit_selector;
    secure_link_md5 "panai-audit-path-v1:$uri";
    access_log /var/log/nginx/access.log main if=$panai_audit_regular;
    access_log /var/log/nginx/access.log panai_masked_sub if=$panai_audit_write;
'''
    common = common.replace('@LINK@', _selector(path)).replace('@JSON@', _selector(path + b'.json'))
    return common.replace('@REF@', ref), server
