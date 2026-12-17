# Third Party Notices

PanAI-FreeVPN integrates with or documents workflows for upstream proxy projects. This repository does not vendor their source code.

## Xray-core

- Repository: <https://github.com/XTLS/Xray-core>
- The server and local client use [Xray-core v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9).
- License: Mozilla Public License 2.0
- Role: main proxy engine and server/client runtime target.

If PanAI-FreeVPN distributes Xray binaries, keep the upstream license notice and provide access to the corresponding Xray source as required by MPL-2.0. Modifications to Xray-covered source files must remain under MPL-2.0.

## sing-box

- Repository: <https://github.com/SagerNet/sing-box>
- License: GNU General Public License v3.0 (or later)
- Role: optional system-wide TUN routing layer, invoked as a standalone systemd service; PanAI-FreeVPN only generates its JSON config and runs the official binary.

PanAI-FreeVPN does not vendor, copy or fork sing-box source code. Running sing-box as a separate process and generating its configuration is aggregation/interoperation and does not place PanAI-FreeVPN's AGPL-3.0 code under GPL-3.0. If you redistribute sing-box binaries, keep its license notice and provide the corresponding source as required by GPL-3.0.

## v2rayN

- Repository: <https://github.com/2dust/v2rayN>
- Referenced release: <https://github.com/2dust/v2rayN/releases/tag/7.21.3>
- License: GNU General Public License v3.0
- Role: Windows client compatibility reference for VLESS links, subscriptions, QR import, Xray TUN and user workflows.

Do not copy or modify v2rayN code in this AGPL-3.0-licensed repository unless the resulting distribution is handled under GPL-3.0-compatible terms.

## v2rayNG

- Repository: <https://github.com/2dust/v2rayNG>
- Referenced release page: <https://github.com/2dust/v2rayNG/releases>
- Referenced release: 2.1.7
- License: GNU General Public License v3.0
- Role: Android client compatibility reference for VLESS links, subscriptions, QR import, process routing, Xray TUN and user workflows.

Do not copy or modify v2rayNG code in this AGPL-3.0-licensed repository unless the resulting distribution is handled under GPL-3.0-compatible terms.

## Practical Rule

- Protocol compatibility, link generation, subscription generation, QR code generation and documentation are acceptable in this repository.
- Directly copying GPL client code requires the derivative client to follow GPL-3.0.
- Production node credentials must remain outside this public repository.
