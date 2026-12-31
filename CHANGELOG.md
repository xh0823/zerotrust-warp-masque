# 更新记录

## Strict compatibility hardening

- 注册 POST 成功后回读设备 GET 状态；只对明确的 1015 注册响应重试，避免 GET 失败时重复创建设备。
- MASQUE PATCH 后重新 GET，并验证 tunnel_type / key_type。
- 移除静态 Endpoint、Peer 公钥 fallback；缺少服务端必要字段时停止导出。
- WireGuard/MASQUE 配置地址、公钥和 Endpoint 增加校验。
- 敏感配置、设备 Token、调试响应、二维码和分享链接改为尽可能使用 0600 权限和原子写入。
- MASQUE 临时 WireGuard 注册密钥改为真实 X25519 密钥，不再使用任意随机字节冒充公钥。
- WireGuard 探测器不再使用公共 Peer 默认密钥。
- 修复 `wg_probe.py` 创建 socket 失败时 finally 可能再次触发异常的问题。
- `zt_new_run.py` 增加参数校验，并在读取验证码后删除验证码文件。
- 增加 7 项本地单元测试。

## 兼容边界

本次没有把历史 `api.cloudflareclient.com/v0a2158` / `v0a4471` 擅自替换成未经公开文档确认的新 API，也没有伪造新版客户端版本标识。Cloudflare One Client 2026+ 的新版设备注册、硬件绑定认证和后量子 MASQUE 不属于本项目已实现范围。
