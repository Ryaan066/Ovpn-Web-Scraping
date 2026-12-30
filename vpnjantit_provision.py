"""Provision VPNJantit free OpenVPN accounts with a headed UC browser."""

import hashlib
import html
import os
import re
import sys
import time

from onevpn_core.vpnjantit import BASE_URL, list_vpnjantit_servers

CREATE_URL = BASE_URL + "/create-free-account?server={code}&type=OpenVPN"
POST_URL = BASE_URL + "/create-free-account?type=OpenVPN&server={code}"
VPN_SUFFIX = "-vpnjantit.com"

_POST_JS = """
var callback = arguments[arguments.length - 1];
var body = new URLSearchParams();
body.set('user', arguments[0]);
body.set('pass', arguments[1]);
body.set('cf-turnstile-response', arguments[2]);
fetch('/create-free-account?type=OpenVPN&server=' + encodeURIComponent(arguments[3]), {
  method: 'POST',
  credentials: 'include',
  headers: {'Content-Type': 'application/x-www-form-urlencoded'},
  body: body.toString()
}).then(function (r) { return r.text(); })
  .then(function (text) { callback(text); })
  .catch(function (err) { callback('FETCHERR:' + err); });
"""

_TOKEN_JS = (
    "var e = document.querySelector('[name=\"cf-turnstile-response\"]');"
    "return e ? e.value : '';"
)
_HCAPTCHA_JS = "return !!document.querySelector('.h-captcha');"
_TURNSTILE_JS = "return !!document.querySelector('.cf-turnstile');"

GUI_CLICK_DELAY_SEC = 4.0
WAIT_PER_ATTEMPT_SEC = 16.0
MAX_ATTEMPTS = 4


def _visible_text(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html or "", flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _passuser_cookie(site_pass: str) -> str:
    md5_hex = hashlib.md5(site_pass.encode("utf-8")).hexdigest()
    return md5_hex.encode("ascii").hex()


def _click_turnstile_widget(sb) -> bool:
    """Fallback: click an embedded Turnstile widget via in-page JS + CDP mouse."""
    iframe = None
    for selector in ("iframe[src*='turnstile']", ".cf-turnstile iframe", "iframe"):
        try:
            iframe = sb.driver.find_element("css selector", selector)
            break
        except Exception:
            iframe = None
    if iframe is None:
        return False
    try:
        rect = iframe.rect
        center_x = int(rect["x"] + rect["width"] / 2)
        center_y = int(rect["y"] + rect["height"] / 2)
    except Exception:
        center_x = center_y = 0
    try:
        sb.driver.switch_to.frame(iframe)
        sb.driver.execute_script(
            "var e=document.querySelector('input,[role=checkbox],body');"
            "if(e){e.click();}"
        )
        sb.driver.switch_to.parent_frame()
    except Exception:
        try:
            sb.driver.switch_to.parent_frame()
        except Exception:
            pass
    if center_x and center_y:
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            try:
                sb.driver.execute_cdp_cmd(
                    "Input.dispatchMouseEvent",
                    {
                        "type": event_type,
                        "x": center_x,
                        "y": center_y,
                        "button": "left",
                        "clickCount": 1,
                    },
                )
            except Exception:
                break
    return True


def _gui_click_turnstile(sb) -> bool:
    """Use SeleniumBase's OS-level (pyautogui) click for Cloudflare Turnstile."""
    for method_name in ("uc_gui_click_cf", "uc_gui_click_captcha"):
        method = getattr(sb.driver, method_name, None)
        if method is None:
            method = getattr(sb, method_name, None)
        if method is None:
            continue
        try:
            method()
            return True
        except Exception:
            continue
    return False


def _wait_for_turnstile(sb, timeout_sec: float = WAIT_PER_ATTEMPT_SEC) -> str:
    deadline = time.monotonic() + timeout_sec
    started = time.monotonic()
    gui_clicked = False
    while time.monotonic() < deadline:
        try:
            token = sb.execute_script(_TOKEN_JS) or ""
        except Exception:
            token = ""
        if token:
            return token
        elapsed = time.monotonic() - started
        if (not gui_clicked) and elapsed >= GUI_CLICK_DELAY_SEC:
            # First try OS-level (pyautogui) click, which Turnstile trusts more.
            if not _gui_click_turnstile(sb):
                _click_turnstile_widget(sb)
            gui_clicked = True
        time.sleep(0.5)
    return ""


def _create_account(sb, code: str, prefix: str, password: str) -> str:
    token = ""
    attempts = []
    for _ in range(MAX_ATTEMPTS):
        try:
            sb.open(CREATE_URL.format(code=code))
        except Exception as exc:
            attempts.append(f"open_error:{str(exc)[:60]}")
            continue
        try:
            if sb.execute_script(_HCAPTCHA_JS):
                attempts.append("hcaptcha")
                continue
        except Exception:
            pass
        try:
            has_turnstile = bool(sb.execute_script(_TURNSTILE_JS))
        except Exception:
            has_turnstile = False
        token = _wait_for_turnstile(sb)
        attempts.append(
            f"turnstile={'yes' if has_turnstile else 'no'},token={'yes' if token else 'no'}"
        )
        if token:
            break
    if not token:
        return "FAIL:no_turnstile_token[" + ";".join(attempts) + "]"
    try:
        response_html = sb.execute_async_script(_POST_JS, prefix, password, token, code)
    except Exception as exc:
        return f"FAIL:post_error:{exc}"
    if not isinstance(response_html, str):
        response_html = str(response_html)
    if response_html.startswith("FETCHERR:"):
        return response_html
    text = _visible_text(response_html)
    lower = text.lower()
    if "please do the captcha" in lower or "captcha error" in lower:
        return "FAIL:captcha_rejected"
    if prefix.lower() in lower or (prefix + VPN_SUFFIX).lower() in lower:
        return "OK"
    if "already" in lower:
        return "EXISTS:" + text[:160]
    return "UNKNOWN:" + text[:200]


def main() -> int:
    site_user = os.environ.get("VPNJANTIT_SITE_USER", "").strip()
    site_pass = os.environ.get("VPNJANTIT_SITE_PASS", "").strip()
    vpn_user = os.environ.get("VPNJANTIT_VPN_USER", "").strip()
    vpn_pass = os.environ.get("VPNJANTIT_VPN_PASS", "").strip()
    if not vpn_user or not vpn_pass:
        print("VPNJantit provision: missing VPNJANTIT_VPN_USER / VPNJANTIT_VPN_PASS.")
        return 1
    prefix = vpn_user[:-len(VPN_SUFFIX)] if vpn_user.endswith(VPN_SUFFIX) else vpn_user
    if not re.fullmatch(r"[A-Za-z0-9]{1,14}", prefix):
        print(f"VPNJantit provision: invalid VPN username prefix: {prefix!r}")
        return 1
    if not re.fullmatch(r"[A-Za-z0-9]{1,50}", vpn_pass):
        print("VPNJantit provision: VPN password must be letters and numbers only.")
        return 1

    servers = list_vpnjantit_servers()
    wanted = [c.strip() for c in os.environ.get("VPNJANTIT_PROVISION_SERVERS", "").split(",") if c.strip()]
    if wanted:
        wanted_set = set(wanted)
        servers = [s for s in servers if s["code"] in wanted_set]
    limit = int(os.environ.get("VPNJANTIT_PROVISION_LIMIT", "0") or "0")
    if limit > 0:
        servers = servers[:limit]
    if not servers:
        print("VPNJantit provision: no target servers.")
        return 1
    print(f"VPNJantit provision: target {len(servers)} server(s), username={vpn_user}")

    from seleniumbase import SB

    ok = 0
    failed = 0
    with SB(uc=True, xvfb=True, locale="en") as sb:
        sb.open(BASE_URL + "/")
        if site_user and site_pass:
            try:
                sb.driver.add_cookie({
                    "name": "namauser", "value": site_user, "domain": "www.vpnjantit.com",
                    "path": "/", "secure": True, "httpOnly": True,
                })
                sb.driver.add_cookie({
                    "name": "passuser", "value": _passuser_cookie(site_pass), "domain": "www.vpnjantit.com",
                    "path": "/", "secure": True, "httpOnly": True,
                })
            except Exception as exc:
                print(f"VPNJantit provision: cookie setup warning: {exc}")
        for index, server in enumerate(servers, 1):
            code = server["code"]
            try:
                status = _create_account(sb, code, prefix, vpn_pass)
            except Exception as exc:
                status = f"FAIL:exception:{exc}"
            if status == "OK":
                ok += 1
            else:
                failed += 1
            print(f"VPNJANTIT PROVISION [{index}/{len(servers)}] {code}: {status}", flush=True)
            time.sleep(0.8)
    print(f"VPNJantit provision summary: ok={ok} failed={failed} total={len(servers)}")
    return 0 if ok > 0 or failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
