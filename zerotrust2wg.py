文件说明:
  warp-wireguard.conf  标准 WireGuard 配置（官方客户端不认 reserved 字段）
  warp-surge.txt       Surge 片段，含 client-id，直接粘贴即用
  warp-singbox.json    sing-box wireguard outbound
  warp-wireguard-qr.png Shadowrocket 扫码导入二维码（含私钥，勿外传）
  warp-account.json    账户信息存档（含私钥，勿外传）

设备会出现在 Zero Trust 后台 Settings → WARP Client → Devices 列表里。
验证: 走 WARP 出口访问 https://www.cloudflare.com/cdn-cgi/trace ，
      显示 warp=on / warp=plus 即成功。
""")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--qr":
        generate_wireguard_qr(Path(__file__).resolve().parent / "out")
        print("WireGuard 二维码已生成: out/warp-wireguard-qr.png")
        return
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    arg = sys.argv[1]
    if arg in ("--clip", "-c"):
        token = clean_token(subprocess.run(
            ["pbpaste"], capture_output=True, check=True).stdout.decode())
    else:
        token = clean_token(arg)

    print("[1/3] 生成 X25519 密钥对 ...")
    priv, pub = gen_keypair()

    print("[2/3] 调用历史 v0a2158 兼容接口注册设备（非新版官方注册协议）...")
    try:
        resp = register(pub, token)
    except TeamTokenError as e:
        print(f"\n注册失败: HTTP {e.code}\n{e.detail[:500]}")
        if e.code in (401, 403):
            print("\nToken 无效或已过期（可能已过期）。"
                  "请回网页重新拿一个新 token，复制后立刻重跑本脚本"
                  "（可用 --clip 直接读剪贴板）。")
        sys.exit(2)

    validate_team_or_cleanup(resp)

    print("[3/3] 生成配置文件 ...")
    write_outputs(resp, priv, pub)


if __name__ == "__main__":
    main()
