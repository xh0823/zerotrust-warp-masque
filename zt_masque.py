#!/usr/bin/env python3
"""
zt_masque.py — 把 Cloudflare Zero Trust (WARP) 设备切换到 MASQUE 模式，
导出 usque（开源 WARP MASQUE 客户端）可直接使用的 config.json。

兼容说明：此脚本调用历史 WARP 注册接口，不代表复刻了 Cloudflare One Client 2026+ 的新版注册协议。
历史设备切换请求格式（非新版公开 API 规范）:
    PATCH https://api.cloudflareclient.com/v0a4471/reg/<device_id>
    Authorization: Bearer <device_token>
    {"key": "<P-256 公钥 SPKI DER 的 base64>", "key_type": "secp256r1",
     "tunnel_type": "masque"}
切换后设备改用 HTTP/3 (QUIC, UDP 443, cf-connect-ip) 接入，
对网络而言就是普通 HTTPS/QUIC 流量，端口也和网页流量一致。

用法:
    .venv/bin/python zt_masque.py            # 把 out/warp-account.json 里的 Zero Trust
                                             # 设备切换为 MASQUE（不影响原 WireGuard 密钥，
                                             # --revert 随时切回）
    .venv/bin/python zt_masque.py --revert   # 切回 WireGuard，原 Surge 配置继续可用
    .venv/bin/python zt_masque.py --check    # 只查看设备当前状态，不做修改
    .venv/bin/python zt_masque.py --free     # 注册一台免费 WARP 设备并开 MASQUE
                                             # （不碰 Zero Trust，可当免费落地/测试）
    .venv/bin/python zt_masque.py --new [组织名] [邮箱]
                                             # OTP 登录拿新 team token，注册全新 Zero Trust
                                             # 设备并直接开 MASQUE（不动现有设备）

输出:
    out/warp-masque.json        usque config 格式（含 P-256 私钥，勿外传）
    out/debug_masque_resp.json  API 原始响应（排查用）

使用节点（usque 二进制: github.com/Diniboy1123/usque/releases）:
    usque -c out/warp-masque.json --sni-address zt-masque.cloudflareclient.com socks
    → 本地 SOCKS5 127.0.0.1:1080（Zero Trust 设备用 zt-masque SNI，
      免费设备用 consumer-masque.cloudflareclient.com）
"""

import base64
import datetime
import json
import ipaddress
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from secure_io import ensure_private_dir, secure_write, secure_write_json
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from zerotrust2wg import gen_keypair, validate_team_or_cleanup  # noqa: E402

API = "https://api.cloudflareclient.com/v0a4471"
HEADERS = {
    "User-Agent": "WARP for Android",
    "CF-Client-Version": "a-6.35-4471",
    "Content-Type": "application/json; charset=UTF-8",
    "Connection": "Keep-Alive",
}
OUT_DIR = Path(__file__).resolve().parent / "out"
NODES_DIR = OUT_DIR / "masque-nodes"
ACCOUNT_JSON = OUT_DIR / "warp-account.json"
SNI_TEAM = "zt-masque.cloudflareclient.com"
SNI_FREE = "consumer-masque.cloudflareclient.com"


def _run(cmd, input=None):
    return subprocess.run(cmd, input=input, capture_output=True,
                          check=True).stdout


def gen_ec_keypair():
    """生成 P-256 密钥对。

    返回 (sec1_priv_b64, spki_pub_b64):
      sec1_priv_b64 — SEC1 DER 私钥的 base64，写进 usque config 的 private_key
      spki_pub_b64  — SPKI DER 公钥的 base64，PATCH 上传给 Cloudflare
    """
    pem = _run(["openssl", "ecparam", "-name", "prime256v1",
                "-genkey", "-noout"])
    sec1_der = _run(["openssl", "ec", "-outform", "DER"], input=pem)
    spki_der = _run(["openssl", "ec", "-pubout", "-outform", "DER"], input=pem)
    return (base64.b64encode(sec1_der).decode(),
            base64.b64encode(spki_der).decode())


def api(method, path, token=None, body=None):
    headers = dict(HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        f"{API}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def register_device(jwt=None):
    """注册新设备：先提供真实 X25519 公钥，再切换到 MASQUE。"""
    _wg_private, wg_public = gen_keypair()
    body = {
        "key": wg_public,
        "install_id": "",  # usque 的注册请求 install_id 留空
        "fcm_token": "",
        "tos": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z"),
        "model": "PC",
        "serial_number": __import__("uuid").uuid4().hex,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "zh_CN",
    }
    headers = {}
    if jwt:
        headers["CF-Access-Jwt-Assertion"] = jwt
    # 带 JWT 头注册，这里单独发，避免 api() 签名耦合
    req = urllib.request.Request(
        f"{API}/reg", data=json.dumps(body).encode(),
        headers={**HEADERS, **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        created = json.load(r)
    device_id, device_token = created.get("id"), created.get("token")
    if not device_id or not device_token:
        raise RuntimeError("注册响应缺少设备 id/token，拒绝继续")
    current = api("GET", f"/reg/{device_id}", token=device_token)
    current.setdefault("id", device_id)
    current.setdefault("token", device_token)
    if not current.get("account") and created.get("account"):
        current["account"] = created["account"]
    return current


def get_device(device_id, device_token):
    """从服务端重新读取设备当前状态；不把 PATCH 回包当最终配置。"""
    current = api("GET", f"/reg/{device_id}", token=device_token)
    if current.get("id") and current["id"] != device_id:
        raise RuntimeError("GET 设备状态返回了不同的 device id")
    current.setdefault("id", device_id)
    current.setdefault("token", device_token)
    return current


def enroll_masque(device_id, device_token, spki_pub_b64, name=None):
    body = {
        "key": spki_pub_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    }
    if name:
        body["name"] = name
    api("PATCH", f"/reg/{device_id}", token=device_token, body=body)
    current = get_device(device_id, device_token)
    if current.get("tunnel_type") != "masque":
        raise RuntimeError(f"服务端回读 tunnel_type={current.get('tunnel_type')!r}，并未确认切换到 MASQUE")
    if current.get("key_type") != "secp256r1":
        raise RuntimeError(f"服务端回读 key_type={current.get('key_type')!r}，未确认 P-256 注册密钥")
    return current


def revert_wireguard(device_id, device_token, wg_pub_b64):
    """切回 WireGuard：把保存的 X25519 公钥 PATCH 回去。"""
    api("PATCH", f"/reg/{device_id}", token=device_token, body={
        "key": wg_pub_b64,
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
    })
    current = get_device(device_id, device_token)
    if current.get("tunnel_type") != "wireguard":
        raise RuntimeError(f"服务端回读 tunnel_type={current.get('tunnel_type')!r}，未确认切回 WireGuard")
    if current.get("key_type") != "curve25519":
        raise RuntimeError(f"服务端回读 key_type={current.get('key_type')!r}，未确认 X25519 注册密钥")
    return current


def host_only(ep):
    """'162.159.198.1:0' -> '162.159.198.1'；'[2606:4700:103::]:0' -> '2606:4700:103::'。"""
    if not ep:
        return ""
    if ep.startswith("["):
        ep = ep[1:].split("]", 1)[0]
    if ep.endswith(":0"):  # API 返回的端口是占位 :0，实际端口由 usque 决定(443)
        ep = ep[:-2]
    return ep


def pick_addresses(resp):
    addr = ((resp.get("config") or {}).get("interface") or {}).get("addresses") or {}
    v4, v6 = addr.get("v4", ""), addr.get("v6", "")
    if not v4:
        raise ValueError("MASQUE API 响应缺少隧道 IPv4 地址")
    try:
        ipaddress.ip_interface(v4 if "/" in v4 else f"{v4}/32")
        if v6:
            ipaddress.ip_interface(v6 if "/" in v6 else f"{v6}/128")
    except ValueError as exc:
        raise ValueError(f"MASQUE 隧道地址格式无效: {exc}") from exc
    return v4.split("/")[0], v6.split("/")[0] if v6 else ""


def save_debug(resp):
    ensure_private_dir(OUT_DIR)
    secure_write_json(OUT_DIR / "debug_masque_resp.json", resp)


def build_and_save(resp, priv_b64, access_token):
    if resp.get("tunnel_type") != "masque":
        raise ValueError(f"设备当前 tunnel_type={resp.get('tunnel_type')!r}，不是 masque；拒绝导出")
    if resp.get("key_type") != "secp256r1":
        raise ValueError(f"设备当前 key_type={resp.get('key_type')!r}，未确认 P-256；拒绝导出")
    peers = ((resp.get("config") or {}).get("peers") or [])
    if not peers:
        raise ValueError("MASQUE 注册响应缺少 peer，拒绝生成伪配置")
    peer = peers[0]
    ep = peer.get("endpoint") or {}
    v4, v6 = pick_addresses(resp)
    endpoint_v4 = host_only(ep.get("v4"))
    endpoint_v6 = host_only(ep.get("v6"))
    public_key = peer.get("public_key")
    if not endpoint_v4 or not public_key:
        raise ValueError("MASQUE 响应缺少 Endpoint IPv4 或服务器公钥")
    try:
        ipaddress.ip_address(endpoint_v4)
        if endpoint_v6:
            ipaddress.ip_address(endpoint_v6)
        if len(base64.b64decode(public_key, validate=True)) != 32:
            raise ValueError("服务器公钥长度不是 32 字节")
    except Exception as exc:
        raise ValueError(f"MASQUE Endpoint/服务器公钥无效: {exc}") from exc
    acct = resp.get("account", {})
    is_team = "team" in (acct.get("account_type") or "").lower()
    if not resp.get("id") or not access_token:
        raise ValueError("MASQUE 配置缺少设备 ID 或设备 Token")

    cfg = {
        "private_key": priv_b64,
        "endpoint_v4": endpoint_v4,
        "endpoint_v6": endpoint_v6,
        # 不再把消费级静态地址伪装成 Zero Trust 的 TCP 回退端点。
        "endpoint_h2_v4": "",
        "endpoint_h2_v6": "",
        "endpoint_pub_key": public_key,
        "id": resp.get("id"),
        "access_token": access_token,
        "ipv4": v4,
        "ipv6": v6,
    }
    ensure_private_dir(OUT_DIR)
    secure_write_json(OUT_DIR / "warp-masque.json", cfg)

    sni = SNI_TEAM if is_team else SNI_FREE
    # Shadowrocket 的 MASQUE 分享格式。二维码内含私钥和 access token 等敏感
    # 凭据，导出的 PNG/链接只能交给受信任的设备，不能公开分享。
    node_name = f"masque-{cfg['id'] or 'unknown'}"
    node_cfg = dict(cfg, sni=sni)
    ensure_private_dir(NODES_DIR)
    node_json = NODES_DIR / f"{node_name}.json"
    secure_write_json(node_json, node_cfg)
    link = "masque://{}:443?{}#{}".format(
        cfg["endpoint_v4"],
        urlencode({
            "publicKey": cfg["endpoint_pub_key"],
            "privateKey": cfg["private_key"],
            "ip": cfg["ipv4"],
            "dns": "162.159.36.1",
            "mtu": "1280",
            "sni": sni,
            "udp": "1",
            "cc": "cubic",
            "keepalive": "30",
            "flag": "CDN",
        }),
        node_name,
    )
    link_file = NODES_DIR / f"{node_name}.txt"
    secure_write(link_file, link + "\n")
    try:
        import qrcode
    except ImportError:
        sys.exit("缺少二维码组件。请执行: python3 -m pip install -r requirements.txt")
    qr_file = NODES_DIR / f"{node_name}.png"
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,
                       box_size=10, border=4)
    qr.add_data(link)
    qr.make(fit=True)
    qr.make_image(fill_color="black", back_color="white").save(qr_file)
    try:
        qr_file.chmod(0o600)
    except OSError:
        pass
    print(f"""
MASQUE 节点已导出到 {OUT_DIR / 'warp-masque.json'} ✔
Shadowrocket 导入二维码: {qr_file} ✔
节点链接（含敏感凭据）: {link_file}

  设备 ID:     {cfg['id']}
  账户类型:    {acct.get('account_type', '?')}{'（Zero Trust，用 zt-masque SNI）' if is_team else '（免费，用 consumer-masque SNI）'}
  Endpoint:    {cfg['endpoint_v4']}:443 (UDP/HTTP/3){', ' + cfg['endpoint_v6'] if cfg['endpoint_v6'] else ''}
  隧道内地址:  {cfg['ipv4']} / {cfg['ipv6']}

未自动启动本地 SOCKS5。请在 ./manage.sh 菜单中先查看/选择节点，再手动启动。

验证: 挂上代理访问 https://www.cloudflare.com/cdn-cgi/trace 显示 warp=on 即成功。
""")
    return cfg


def cmd_list():
    """列出已导出的节点；不启动任何本地代理。"""
    if not NODES_DIR.exists():
        print("暂无已导出的 MASQUE 节点。")
        return
    nodes = sorted(NODES_DIR.glob("masque-*.json"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    if not nodes:
        print("暂无已导出的 MASQUE 节点。")
        return
    for i, path in enumerate(nodes, 1):
        cfg = json.loads(path.read_text())
        print(f"{i}) {path.name}: {cfg.get('endpoint_v4', '?')}:443  "
              f"IP {cfg.get('ipv4', '?')}  SNI {cfg.get('sni', '?')}")


def load_account():
    if not ACCOUNT_JSON.exists():
        sys.exit(f"未找到 {ACCOUNT_JSON}。先跑一次 zt_login.py，"
                 "或用 --free / --new 注册新设备。")
    return json.loads(ACCOUNT_JSON.read_text())


def cmd_switch():
    """默认: 现有 Zero Trust 设备切换为 MASQUE。"""
    acct = load_account()
    print("注意：使用历史 v0a4471 兼容接口，不是 Cloudflare One Client 2026+ 新版注册协议。")
    print("[1/2] 生成 P-256 密钥对 ...")
    priv_b64, pub_b64 = gen_ec_keypair()
    print(f"[2/2] PATCH 设备 {acct['device_id']} 为 masque 模式 ...")
    try:
        resp = enroll_masque(acct["device_id"], acct["device_token"], pub_b64)
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")
        sys.exit(f"PATCH 失败: HTTP {e.code}\n{detail[:800]}\n"
                 "（若 Zero Trust 后台把 Tunnel Protocol 强制为 WireGuard，"
                 "需管理员放开或改用 --new）")
    if not resp.get("account") and acct.get("account_type"):
        resp["account"] = {"account_type": acct["account_type"],
                           "license": acct.get("license"),
                           "organization": acct.get("organization")}
    save_debug(resp)
    build_and_save(resp, priv_b64, acct["device_token"])
    print("原 WireGuard 密钥未动，随时可用 --revert 切回（Surge 配置不变）。")


def cmd_revert():
    acct = load_account()
    wg_pub = acct.get("public_key")
    if not wg_pub:
        sys.exit("warp-account.json 里没有 public_key，无法切回。")
    print(f"PATCH 设备 {acct['device_id']} 回 wireguard 模式 ...")
    try:
        resp = revert_wireguard(acct["device_id"], acct["device_token"], wg_pub)
    except urllib.error.HTTPError as e:
        sys.exit(f"切回失败: HTTP {e.code}\n{e.read().decode(errors='replace')[:500]}")
    save_debug(resp)
    print("已切回 WireGuard ✔  原 warp-wireguard.conf / Surge 配置可继续使用。")
    print("（可用 --check 确认 tunnel_type 已变回 wireguard）")


def cmd_check():
    acct = load_account()
    try:
        resp = get_device(acct["device_id"], acct["device_token"])
    except urllib.error.HTTPError as e:
        sys.exit(f"查询失败: HTTP {e.code}\n{e.read().decode(errors='replace')[:500]}")
    keep = {k: resp.get(k) for k in
            ("id", "model", "name", "key_type", "tunnel_type", "created",
             "updated")}
    keep["account"] = {k: (resp.get("account") or {}).get(k)
                       for k in ("account_type", "license", "organization")}
    keep["policy"] = resp.get("policy")
    print(json.dumps(keep, indent=2, ensure_ascii=False))


def cmd_free():
    print("注意：使用历史 v0a4471 兼容接口，不是 Cloudflare One Client 2026+ 新版注册协议。")
    print("[1/3] 注册免费 WARP 设备（无需登录）...")
    resp = register_device()
    token = resp.get("token")
    if not resp.get("id") or not token:
        sys.exit(f"注册返回异常:\n{json.dumps(resp, indent=2)[:500]}")
    print(f"      设备 {resp['id']} ({(resp.get('account') or {}).get('account_type', '?')})")
    print("[2/3] 生成 P-256 密钥对并 PATCH 为 masque ...")
    priv_b64, pub_b64 = gen_ec_keypair()
    resp = enroll_masque(resp["id"], token, pub_b64)
    save_debug(resp)
    print("[3/3] 导出 usque 配置 ...")
    build_and_save(resp, priv_b64, token)


def cmd_new():
    print("注意：使用历史 v0a4471 兼容接口，不是 Cloudflare One Client 2026+ 新版注册协议。")
    org = (sys.argv[2] if len(sys.argv) > 2
           else input("组织名 (xxx.cloudflareaccess.com 里的 xxx): ").strip())
    email = (sys.argv[3] if len(sys.argv) > 3 else input("登录邮箱: ").strip())

    from zt_login import AccessLogin, find_token
    a = AccessLogin(org)
    a.start()
    print("提交邮箱，请查收一次性验证码 ...")
    _, html1 = a.submit_email(email)
    if not a.parse_code_form(html1):
        sys.exit("未解析到验证码表单，稍后再试（注意 OTP 发码限频）。")
    code = input("输入验证码: ").strip()
    final_url, final_html = a.submit_code(code)
    jwt = find_token(a, final_url, final_html)
    if not jwt:
        sys.exit("未能提取 team token。")

    print("[1/3] 用 team token 注册全新 Zero Trust 设备 ...")
    resp = register_device(jwt)
    validate_team_or_cleanup(resp)
    token = resp.get("token")
    print("[2/3] 生成 P-256 密钥对并 PATCH 为 masque ...")
    priv_b64, pub_b64 = gen_ec_keypair()
    resp = enroll_masque(resp["id"], token, pub_b64)
    save_debug(resp)
    print("[3/3] 导出 usque 配置 ...")
    build_and_save(resp, priv_b64, token)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode in ("", "--switch"):
        cmd_switch()
    elif mode == "--revert":
        cmd_revert()
    elif mode == "--check":
        cmd_check()
    elif mode == "--free":
        cmd_free()
    elif mode == "--new":
        cmd_new()
    elif mode == "--list":
        cmd_list()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
