#!/usr/bin/env python3
"""
zt_login.py — 本地复刻 Zero Trust 网页工具：直接对接 Cloudflare 官方
Access 登录接口拿 Team Token，并在 token 尚未过期时立刻注册 WARP 设备、
导出 WireGuard 配置。

与第三方网页工具的区别:
  - 邮箱 / 一次性验证码只在你本机 <-> cloudflareaccess.com 之间传输
  - 拿到 token 后 0 秒延迟注册，不用抢 60 秒时效
  - 私钥本地生成，只在本地保存

用法:
    .venv/bin/python zt_login.py [组织名] [邮箱]
    # 组织名即 xxx.cloudflareaccess.com 中的 xxx，两项缺省时会交互询问
"""

import base64
import datetime
import html as html_mod
import http.cookiejar
import json
import re
from html.parser import HTMLParser
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from zerotrust2wg import (  # noqa: E402
    gen_keypair, register, validate_team_or_cleanup, write_outputs)

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
      "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15")
# Cloudflare Access 一次性验证码(OTP)连接器的固定 ID
OTP_CONNECTOR = "00000000-0000-0000-0000-000000000000"
JWT_RE = re.compile(r"[A-Za-z0-9_-]{30,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
OUT_DIR = Path(__file__).resolve().parent / "out"


class _FormParser(HTMLParser):
    """Extract form actions and successful input controls without executing JS."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag.lower() == "form":
            self.current = {"action": a.get("action", ""),
                            "method": (a.get("method") or "get").lower(),
                            "fields": [], "has_email": False, "has_code": False}
            self.forms.append(self.current)
        elif self.current is not None and tag.lower() == "input":
            name = a.get("name")
            if name:
                value = a.get("value", "")
                self.current["fields"].append((name, value))
                typ = (a.get("type") or "text").lower()
                if name.lower() == "email" or typ == "email":
                    self.current["has_email"] = True
                if name.lower() == "code":
                    self.current["has_code"] = True

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current = None


def _parse_forms(body):
    parser = _FormParser()
    parser.feed(body)
    return parser.forms


class AccessLogin:
    def __init__(self, org):
        if not re.fullmatch(r"[A-Za-z0-9-]+", org):
            raise ValueError("组织名格式不正确")
        self.base = f"https://{org}.cloudflareaccess.com"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self.opener.addheaders = [("User-Agent", UA)]
        self.action = None
        self.email_fields = []
        self.kid = ""
        self.meta = ""
        self.code_action = None
        self.code_fields = {}

    def _open(self, url, data=None):
        req = urllib.request.Request(
            url, data=data, method="POST" if data is not None else "GET")
        return self.opener.open(req, timeout=30)

    def start(self):
        """Open /warp and retain the actual login URL and form hidden fields."""
        r = self._open(f"{self.base}/warp")
        page_url = r.geturl()
        body = r.read().decode(errors="replace")
        query = urllib.parse.parse_qs(urllib.parse.urlparse(page_url).query)
        self.kid = query.get("kid", [""])[0]
        self.meta = query.get("meta", [""])[0]

        forms = _parse_forms(body)
        form = next((f for f in forms if f["has_email"]), None)
        if form is None:
            form = next((f for f in forms if f["method"] == "post"), None)
        if form is None or not form["action"]:
            raise RuntimeError("登录页未找到可提交的邮箱表单（页面结构可能已变化）")
        self.action = self.abs_url(form["action"])
        self.email_fields = list(form["fields"])
        return page_url

    def abs_url(self, action):
        return urllib.parse.urljoin(self.base + "/", html_mod.unescape(action))

    @staticmethod
    def _set_field(fields, name, value):
        """Replace a field while retaining its original position and other fields."""
        out, replaced = [], False
        for key, old in fields:
            if key == name:
                if not replaced:
                    out.append((key, value))
                    replaced = True
            else:
                out.append((key, old))
        if not replaced:
            out.append((name, value))
        return out

    def submit_email(self, email):
        # Preserve every field supplied by Cloudflare's live HTML form. The
        # known OTP fields are added only when the form did not provide them.
        fields = list(self.email_fields)
        fields = self._set_field(fields, "email", email)
        defaults = [
            ("client_id", self.kid),
            ("connector_id", OTP_CONNECTOR),
            ("connector_type", "OTP"),
            ("redirect_url", "/warp"),
        ]
        present = {k for k, _ in fields}
        fields.extend((k, v) for k, v in defaults if k not in present and v)
        data = urllib.parse.urlencode(fields).encode()
        r = self._open(self.action, data)
        return r.geturl(), r.read().decode(errors="replace")

    def parse_code_form(self, body):
        """Parse the OTP form and preserve all supplied hidden/input values."""
        forms = _parse_forms(body)
        form = next((f for f in forms if f["has_code"]), None)
        if form is None or not form["action"]:
            return False
        self.code_action = self.abs_url(form["action"])
        self.code_fields = [(k, v) for k, v in form["fields"] if k != "code"]
        return True

    def submit_code(self, code):
        fields = self._set_field(self.code_fields, "code", code)
        r = self._open(self.code_action, urllib.parse.urlencode(fields).encode())
        return r.geturl(), r.read().decode(errors="replace")

    def login_url_summary(self, url):
        """Safe URL diagnostics: never print kid/meta values or JWTs."""
        parsed = urllib.parse.urlparse(url)
        names = sorted(urllib.parse.parse_qs(parsed.query).keys())
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path} (query keys: {', '.join(names) or 'none'})"


def jwt_payload(tok):
    try:
        p = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        return {}


def find_token(a, final_url, final_html):
    """从 cookie / 页面 / URL 里找出带 warp 声明的 enrollment JWT。"""
    OUT_DIR.mkdir(exist_ok=True)

    cands = {c.value for c in a.jar}
    cands |= set(JWT_RE.findall(final_html))
    for v in urllib.parse.parse_qs(
            urllib.parse.urlparse(final_url).query).values():
        cands.update(v)

    now = datetime.datetime.now(datetime.timezone.utc).timestamp()
    for t in cands:
        if t.count(".") != 2:
            continue
        p = jwt_payload(t)
        # 严格匹配 enrollment token: 官方签发、type=app、warp=true、未过期
        if (p.get("type") == "app" and p.get("warp") is True
                and p.get("exp", 0) > now
                and str(p.get("iss", "")).endswith(".cloudflareaccess.com")):
            return t
    return None


def save_debug(name, text):
    """Do not persist raw Access HTML: it may contain session material."""
    OUT_DIR.mkdir(exist_ok=True)
    target = OUT_DIR / (Path(name).stem + ".diagnostic.txt")
    target.write_text(
        "原始 Cloudflare Access HTML 未保存，避免泄露会话信息。\n"
        f"响应字符数: {len(text)}\n"
        f"包含表单: {len(_parse_forms(text))}\n"
        f"包含 OTP 字段: {any(f['has_code'] for f in _parse_forms(text))}\n"
    )


def main():
    org = (sys.argv[1] if len(sys.argv) > 1
           else input("组织名 (xxx.cloudflareaccess.com 里的 xxx): ").strip())
    email = (sys.argv[2] if len(sys.argv) > 2
             else input("登录邮箱: ").strip())

    a = AccessLogin(org)
    print("[1/5] 打开官方登录页 ...")
    try:
        page = a.start()
    except Exception as e:
        sys.exit(f"打开登录页失败: {e}\n（确认组织名拼写、以及 Zero Trust 后台"
                 " Login methods 已开启 One-time PIN）")
    print(f"      {a.login_url_summary(page)}")

    print("[2/5] 提交邮箱，请 Cloudflare 发送一次性验证码 ...")
    try:
        url1, html1 = a.submit_email(email)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            sys.exit("Cloudflare 拒绝了发码请求（429 限频）。OTP 邮件有频率上限，"
                     "一般等 ~1 小时后解除，期间别反复重试。")
        raise
    save_debug("debug_email_step.html", html1)
    if re.search(r"(?i)too many|try again later|an error occurred", html1):
        sys.exit("Cloudflare 返回了错误提示（可能限频）。原始页面未保存；"
                 "请稍后再试，避免反复触发限频。")
    if not a.parse_code_form(html1):
        sys.exit("发码请求已发出，但未解析到验证码输入表单。已保存脱敏诊断摘要，可发诊断摘要排查。")

    print("[3/5] 去邮箱查收验证码（发件人 noreply@notify.cloudflare.com）")
    code = input("      输入验证码: ").strip()

    print("[4/5] 验证验证码并提取 WARP Team Token ...")
    final_url, final_html = a.submit_code(code)
    if "/cdn-cgi/access/login" in final_url or \
            "<title>Sign in" in final_html[:3000]:
        save_debug("debug_warp_page.html", final_html)
        sys.exit("验证码提交后仍停留在登录页（验证码错/过期，或已被使用）。"
                 "未保存原始登录页面；请重新获取验证码后再试。")

    token = find_token(a, final_url, final_html)
    if not token:
        sys.exit("未能提取 token。为保护登录会话，原始页面未保存；"
                 "请提供脱敏诊断信息。")
    p = jwt_payload(token)
    print(f"      Token OK（邮箱 {p.get('email')}，"
          f"有效期至 {datetime.datetime.fromtimestamp(p['exp'])}）")

    print("[5/5] 立刻注册设备并导出配置 ...")
    priv, pub = gen_keypair()
    resp = register(pub, token)
    validate_team_or_cleanup(resp)
    write_outputs(resp, priv, pub)


if __name__ == "__main__":
    main()
