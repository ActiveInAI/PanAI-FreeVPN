# 第三方组件与数据源声明

本项目按 AGPL-3.0-or-later 授权（见根目录 `LICENSE`）。下列组件与数据集
来自第三方，各自保留其原许可证与版权，**不受本项目许可证约束**。

未修改的第三方文件一律**原样保留**，不添加本项目的版权头或 SPDX 标识——
在未做改动的代码上署名，会让人误以为其中含有本项目的贡献。若将来对某份
第三方代码做了修改，正确写法是在保留原声明的前提下追加一行：

```
# Modifications Copyright (C) <年份> PanAI
```

---

## 代码

### ip2region（xdb 读取器）

- 用途：中国大陆 IP 的省 / 市判定
- 来源：https://github.com/lionsoul2014/ip2region
- 许可：**Apache-2.0 OR MIT**（双许可，可任选其一）
- 版权：Copyright 2022 The Ip2Region Authors
- 引入方式：`binding/python/ip2region/` 下的读取器**原样引入，未做任何修改**
- 部署位置：`/opt/panai-panel/geodata/ip2region/`

Apache-2.0 §4(c) 与 MIT 均要求保留原版权与许可声明。本项目保留了文件内的
原始声明，并在此处作项目级署名。

---

## 数据集

### ip2region 离线数据库（`ip2region_v4.xdb`）

- 用途：中国大陆省 / 市判定
- 来源：https://github.com/lionsoul2014/ip2region
- 许可：**Apache-2.0 OR MIT**
- 更新：随上游发布

### IPtoASN

- 用途：ASN 与机构归属判定（识别机房、云主机、二次代理）
- 来源：https://iptoasn.com/
- 许可：**PDDL 1.0（Open Data Commons Public Domain Dedication and License）**
- 说明：公共域授权，无使用与再分发限制；数据源自 RouteViews 的 BGP 路由表
- 更新：每日 04:40 自动拉取并重建索引

### DB-IP IP to City Lite

- 用途：中国大陆以外的国家 / 城市判定
- 来源：https://db-ip.com/db/lite.php
- 许可：**CC-BY 4.0（署名 4.0 国际）**
- **署名（许可证要求）：IP Geolocation by DB-IP — https://db-ip.com**
- 更新：每月 5 日自动拉取并重建索引

CC-BY 4.0 要求在使用处给出署名。本项目在以下位置履行该义务：
运维管理文档的「数据来源与署名」章节、以及本文件。

---

## 上游内核

### Xray-core

- 用途：VLESS + REALITY + ML-KEM-768 的服务端与客户端内核
- 来源：https://github.com/XTLS/Xray-core
- 许可：**MPL-2.0**
- 使用上游正式发布的独立二进制文件，未修改源码或静态链接到项目中。
- 服务端和本机客户端已验证 [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)。

---

*本文件随组件变动更新。新增任何第三方组件时，须在此登记用途、来源、许可证，
以及该许可证要求的署名或声明方式。*
