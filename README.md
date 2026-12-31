# Zero Trust WARP 工具箱（兼容版 / 严格校验更新）

本项目用于在用户自己的 Cloudflare Zero Trust 组织中，研究旧版 WARP 注册接口的兼容行为，并把服务端返回的 WireGuard / MASQUE 配置导出到本地客户端。

> **重要：这不是 Cloudflare One Client 2026 年新版官方注册协议的完整实现。** 当前脚本仍使用历史 `api.cloudflareclient.com/v0a.../reg` 接口及旧版客户端标识。Cloudflare One Client 2026.6.0 及以后版本已将编排 API SNI 迁移到 `api.devices.cloudflare.com`；新版硬件绑定注册、区域化接入及后量子握手有额外机制。Cloudflare 公开文档没有给出足以让第三方完整实现新版设备注册握手的接口规范，因此本项目不会伪造新版本号、硬编码未公开 API 或声称复刻官方新版客户端。

如果需要真正的新版官方注册，请使用 Cloudflare One Client / Cloudflare One Agent 的官方登录流程。本项目的旧 API 模式仅作为兼容实验工具，Cloudflare 可能随时调整或停止支持。

## 本次更新重点

- WireGuard 与 MASQUE 注册后均重新读取设备状态；MASQUE 在 PATCH 后必须 GET 回读，确认 `tunnel_type`。
- 移除默认 Peer 公钥、默认 Endpoint 的静默兜底。服务端缺少必要字段时停止导出，不再生成看似成功但无法连接的配置。
- 校验隧道 IP、Endpoint、WireGuard Peer 公钥和 MASQUE 服务端公钥。
- MASQUE 初始注册使用真实生成的 X25519 公钥，不再把任意随机 32 字节当成公钥。
- `out/` 目录设为尽可能严格的权限；设备 Token、私钥、二维码、分享链接和调试响应以 `0600` 原子写入（平台支持时）。
- 增加 `secure_io.py` 作为敏感文件写入工具。
- 补齐 `cryptography` 依赖（`wg_probe.py` 本身也需要它）。

## 当前 API / 协议边界

| 功能 | 本项目兼容实现 | Cloudflare 文档中的新版信息 |
|---|---|---|
| 设备注册 | 历史 `/v0a.../reg` 接口 | 新版客户端编排 SNI 为 `api.devices.cloudflare.com` |
| WireGuard | X25519 / UDP 2408（常见默认端口） | Zero Trust 默认网段 `162.159.193.0/24` |
| MASQUE | 当前导出器使用 P-256 注册密钥格式 | 新版客户端正在推进混合后量子密钥交换；不同平台版本并不相同 |
| 设备凭据 | 本地保存设备 Token 和客户端私钥 | 新版硬件绑定注册可使用设备硬件中的不可导出密钥；不能由普通导出配置复制 |

不要仅通过修改 `CF-Client-Version`、API 路径或 User-Agent 来“升级”注册模式。这些字符串不等于真实协议兼容性。

## 安装

```bash
git clone https://github.com/BlizzardSaber/zerotrust-warp-masque.git
cd zerotrust-warp-masque
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
```

MASQUE 本地 SOCKS5 还需要从 [usque Releases](https://github.com/Diniboy1123/usque/releases) 获取与系统架构匹配的二进制，放在项目目录并命名为 `usque`。需要 `openssl`。

## 菜单

```bash
chmod +x manage.sh
./manage.sh
```

- `1`：通过 Access OTP 获取 enrollment JWT，注册并导出 WireGuard
- `2`：注册新 Zero Trust 设备并切换为 MASQUE
- `3`：选择已导出的 MASQUE 节点并启动/停止本地 SOCKS5
- `4`：查看 SOCKS5 状态
- `5`：查看本地节点列表

命令行也可使用：

```bash
.venv/bin/python zt_masque.py --check
.venv/bin/python zt_masque.py --switch
.venv/bin/python zt_masque.py --revert
.venv/bin/python zt_masque.py --new
```

## 导出前的严格检查

WireGuard 必须具备服务端 Peer 公钥、Endpoint 和隧道 IPv4。MASQUE 必须具备服务端确认的 `tunnel_type=masque`、Endpoint IPv4、公钥和隧道 IPv4。任何必需字段缺失都会中止导出。此行为是有意设计：**宁可报错，也不写入未经服务端确认的占位配置。**

注册 API 的成功响应不等于隧道可用。还需要在客户端侧验证握手、出口和 DNS。`wg_probe.py` 是辅助探测，不是 Cloudflare 官方健康检查，也不能替代实际客户端验证。

## 端口参考

按 Cloudflare One Client 防火墙文档，Zero Trust WireGuard 常见默认端口为 UDP 2408；MASQUE 常见默认端口为 UDP 443。WireGuard 与 MASQUE 使用不同的 Zero Trust 接入网段。具体端点仍以设备实际配置和组织策略为准，不要把普通消费版 WARP 的静态 IP 当成 Zero Trust Endpoint。

## 敏感数据

`out/` 中的 JSON、配置、二维码、分享链接、调试响应可能含设备 Token、私钥或可复用凭据。不要提交 Git、公开上传或发给他人。调试时只分享脱敏后的错误码、协议类型和 Endpoint；不要分享私钥、设备 Token、JWT、OTP 或完整二维码。

## 项目文件

| 文件 | 用途 |
|---|---|
| `manage.sh` | 交互菜单及 SOCKS5 控制 |
| `zt_login.py` | Access OTP 登录与 JWT 提取 |
| `zerotrust2wg.py` | 历史 API WireGuard 注册与导出 |
| `zt_masque.py` | 历史 API MASQUE 注册 / 切换 / 回退 / 导出 |
| `zt_new_run.py` | 非交互 OTP 注册流程 |
| `wg_probe.py` | WireGuard UDP 握手探测辅助工具 |
| `secure_io.py` | 敏感文件原子写入与权限控制 |

## 免责声明

仅用于你有权管理的 Cloudflare Zero Trust 组织及设备。请遵守 Cloudflare 服务条款、组织策略和当地法律。历史私有接口可能变更，使用前请备份现有设备配置。
