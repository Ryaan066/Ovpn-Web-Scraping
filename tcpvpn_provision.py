"""Provision TCPVPN free OpenVPN accounts (one per server) and save config files.

Real site flow (tcpvpn.com):
  1. Country page lists servers; each create form posts `server=<id>` to
     /create-secure-vpn-account and returns a form with `serverid`, `username`,
     `password`, a reCAPTCHA v2 widget and a `create` button.
  2. Optional point-account login at /login-point (username + password) so each
     created account earns 1 point.
  3. Config download posts `server=<host>`, `nama=<host>`, `port=<port>`,
     `downloadconfig=` to /download-config/generate-config.php.

Username/password are generated automatically per server when
TCPVPN_VPN_USER / TCPVPN_VPN_PASS are not set, and are saved to
``tcpvpn_accounts.json`` so the collector can reuse them.

Captcha: the browser clicks the reCAPTCHA checkbox itself (like
vpnjantit_provision.py). No external captcha API is used.

Env vars (all optional):
  TCPVPN_SITE_USER / TCPVPN_SITE_PASS  - optional point-account login.
  TCPVPN_VPN_USER / TCPVPN_VPN_PASS    - fixed username/password (4-12 alnum);
                                         if empty, random ones are generated.
  TCPVPN_PROVISION_SERVERS             - comma-separated server ids (optional).
  TCPVPN_PROVISION_LIMIT               - max servers this run (0 = all).
  TCPVPN_DRY_RUN                       - "1" lists discovered servers only.
  TCPVPN_CONFIG_DIR                    - where .ovpn files are saved (default tcpvpn_configs).
  TCPVPN_ACCOUNTS_FILE                 - account list JSON (default tcpvpn_accounts.json).
"""

import html
import json
import os
import re
import secrets
import sys
import time

import requests

from onevpn_core.tcpvpn import TCPVPN_BASE_URL, discover_servers

CREATE_POST_URL = TCPVPN_BASE_URL + "/create-secure-vpn-account"
DOWNLOAD_POST_URL = TCPVPN_BASE_URL + "/download-config/generate-config.php"
LOGIN_URL = TCPVPN_BASE_URL + "/login-point"
CONFIG_DIR = os.environ.get("TCPVPN_CONFIG_DIR", "tcpvpn_configs")
ACCOUNTS_FILE = os.environ.get("TCPVPN_ACCOUNTS_FILE", "tcpvpn_accounts.json")
DRY_RUN = os.environ.get("TCPVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}
DOWNLOAD_PORTS = [443, 1194, 143]

_ALNUM_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

_TOKEN_JS = (
    "var e = document.querySelector('[name=\"g-recaptcha-response\"]');"
    "return e ? e.value : '';"
)

GUI_CLICK_DELAY_SEC = 4.0
WAIT_PER_ATTEMPT_SEC = 16.0


def _visible_text(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html or "", flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _generate_creds() -> tuple[str, str]:
    username = "tv" + "".join(secrets.choice("0123456789") for _ in range(6))
    while True:
        password = "".join(secrets.choice(_ALNUM) for _ in range(10))
        if any(c.isdigit() for c in password) and any(c.isalpha() for c in password):
            return username, password


def _click_recaptcha_widget(sb) -> bool:
    iframe = None
    for selector in ("iframe[title*='reCAPTCHA']", "iframe[src*='recaptcha']", "iframe"):
        try:
            for cand in sb.driver.find_elements("css selector", selector):
                iframe = cand
                break
            if iframe is not None:
                break
        except Exception:
            iframe = None
    if iframe is None:
        return False
    try:
        sb.driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", iframe)
        time.sleep(0.3)
        rect = iframe.rect
        box_x = int(rect["x"] + 28)
        box_y = int(rect["y"] + 30)
    except Exception:
        box_x = box_y = 0
    try:
        sb.driver.switch_to.frame(iframe)
        anchor = None
        for sel in ("#recaptcha-anchor", ".recaptcha-checkbox-border", "[role=checkbox]"):
            try:
                anchor = sb.driver.find_element("css selector", sel)
                if anchor:
                    break
            except Exception:
                anchor = None
        if anchor is not None:
            try:
                anchor.click()
            except Exception:
                sb.driver.execute_script("arguments[0].click();", anchor)
        sb.driver.switch_to.parent_frame()
    except Exception:
        try:
            sb.driver.switch_to.parent_frame()
        except Exception:
            pass
    if box_x and box_y:
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            try:
                sb.driver.execute_cdp_cmd(
                    "Input.dispatchMouseEvent",
                    {"type": event_type, "x": box_x, "y": box_y, "button": "left", "clickCount": 1},
                )
            except Exception:
                break
    return True


def _gui_click_captcha(sb) -> bool:
    for method_name in ("uc_gui_click_captcha", "uc_gui_click_cf"):
        method = getattr(sb, method_name, None)
        if method is None:
            method = getattr(sb.driver, method_name, None)
        if method is None:
            continue
        try:
            method()
            return True
        except Exception:
            continue
    return False


def _recaptcha_state(sb) -> str:
    try:
        return sb.execute_script(
            "var t=document.querySelector('[name=\"g-recaptcha-response\"]');"
            "var w=document.querySelector('.g-recaptcha');"
            "var ts=[].slice.call(document.querySelectorAll('iframe')).map(function(f){return (f.title||f.src||'?').slice(0,25);}).filter(function(x){return x.indexOf('recaptcha')>-1||x.indexOf('captcha')>-1;});"
            "return 'token='+(t?t.value.length:0)+' widget='+(w?1:0)+' rc_iframes='+ts.join('|');"
        ) or ""
    except Exception as exc:
        return f"state_error:{str(exc)[:60]}"


def _wait_for_recaptcha(sb, timeout_sec: float = 30.0) -> str:
    deadline = time.monotonic() + timeout_sec
    started = time.monotonic()
    clicks = 0
    while time.monotonic() < deadline:
        try:
            token = sb.execute_script(_TOKEN_JS) or ""
        except Exception:
            token = ""
        if token:
            return token
        elapsed = time.monotonic() - started
        if clicks < 3 and (elapsed >= 2.5 if clicks == 0 else int(elapsed) % 7 == 0):
            if clicks == 0:
                if not _gui_click_captcha(sb):
                    _click_recaptcha_widget(sb)
            else:
                _click_recaptcha_widget(sb)
            clicks += 1
            print(f"TCPVPN provision: recaptcha click #{clicks} ({_recaptcha_state(sb)})", flush=True)
        time.sleep(0.5)
    print("TCPVPN provision: recaptcha state: " + _recaptcha_state(sb))
    return ""


def login_site(sb, site_user: str, site_pass: str) -> bool:
    if not site_user or not site_pass:
        return False
    try:
        sb.driver.get(LOGIN_URL)
        time.sleep(1.0)
        sb.type("input[name='username']", site_user)
        sb.type("input[name='password']", site_pass)
        sb.click("button[name='login']")
        time.sleep(2.0)
        text = _visible_text(sb.get_page_source() or "").lower()
        if any(k in text for k in ("logout", "check point", "my point")):
            print("TCPVPN provision: site login OK.")
            return True
        print("TCPVPN provision: site login not confirmed; continuing without points.")
    except Exception as exc:
        print(f"TCPVPN provision: site login error: {exc}")
    return False


def create_account(sb, server: dict, username: str, password: str) -> str:
    server_id = server["id"]
    try:
        sb.driver.get(server["page"])
    except Exception as exc:
        return f"FAIL:open_error:{str(exc)[:80]}"
    time.sleep(1.0)
    try:
        submitted = sb.execute_script(
            "var forms=[].slice.call(document.forms);"
            "var f=forms.find(function(x){return (x.action||'').indexOf('create-secure-vpn-account')>-1 && "
            "x.querySelector('input[name=server][value=\"%s\"]');});"
            "if(!f){return false;} f.submit(); return true;" % server_id
        )
    except Exception as exc:
        return f"FAIL:create_form_error:{str(exc)[:80]}"
    if not submitted:
        return "FAIL:create_button_missing"
    time.sleep(2.5)
    try:
        page = sb.get_page_source() or ""
    except Exception as exc:
        return f"FAIL:read_create_page:{str(exc)[:80]}"
    try:
        cur_url = sb.driver.current_url
    except Exception:
        cur_url = ""
    lower_page = page.lower()
    has_form = ("name='serverid'" in lower_page) or ('name="serverid"' in lower_page)
    if not has_form:
        try:
            with open(f"tcpvpn_debug_{server_id}.html", "w", encoding="utf-8") as fh:
                fh.write(page)
        except Exception:
            pass
        visible = _visible_text(page)
        lowered = visible.lower()
        if "daily provisioning limit" in lowered or "limit reached" in lowered or "has reached" in lowered:
            return "FAIL:ip_daily_limit"
        return f"FAIL:create_form_missing:{cur_url}:{visible[:100]}"

    token = _wait_for_recaptcha(sb)
    if not token:
        return "FAIL:no_recaptcha_token"

    try:
        filled = sb.execute_script(
            "var i=document.querySelector(\"input[name='serverid']\");"
            "var f=i?i.form:null; if(!f){return false;}"
            "var u=f.querySelector(\"input[name='username']\");"
            "var p=f.querySelector(\"input[name='password']\");"
            "if(!u||!p){return false;}"
            "u.value=arguments[0]; p.value=arguments[1];"
            "var b=f.querySelector(\"button[name='create'],button[type='submit'],input[type='submit']\");"
            "if(b){b.click();}else{f.submit();}"
            "return true;",
            username,
            password,
        )
        if not filled:
            sb.type("input[name='username']", username)
            sb.type("input[name='password']", password)
            time.sleep(0.4)
            sb.click("button[name='create']")
    except Exception as exc:
        return f"FAIL:fill_submit_error:{str(exc)[:100]}"
    time.sleep(3.0)
    try:
        result_html = sb.get_page_source() or ""
    except Exception as exc:
        return f"FAIL:read_result:{str(exc)[:80]}"
    text = _visible_text(result_html)
    lower = text.lower()
    if "verification required" in lower or "complete the security" in lower:
        return "FAIL:captcha_rejected"
    if "daily" in lower and "limit" in lower:
        return "FAIL:ip_daily_limit"
    if "already" in lower and "exist" in lower:
        return "EXISTS:" + text[:140]
    if "error!" in lower:
        return "FAIL:server_error:" + text[:180]
    if "success" in lower or username.lower() in lower:
        return "OK"
    return "UNKNOWN:" + cur_url + ":" + text[:200]


def download_config(session: requests.Session, server: dict) -> tuple[str, str]:
    """POST generate-config.php and return (saved_path_or_empty, status)."""
    off = None
    last_error = ""
    for port in DOWNLOAD_PORTS:
        try:
            resp = session.post(
                DOWNLOAD_POST_URL,
                data={
                    "server": server["host"],
                    "nama": server["host"],
                    "port": str(port),
                    "downloadconfig": "",
                },
                headers={
                    "User-Agent": "Mozilla/5.0",
                    "Referer": TCPVPN_BASE_URL + "/create-secure-vpn-account",
                },
                timeout=25,
                verify=True,
            )
        except Exception as exc:
            last_error = f"request_error:{str(exc)[:80]}"
            continue
        if resp.status_code != 200:
            last_error = f"HTTP {resp.status_code}"
            continue
        content = resp.content
        text = content.decode("utf-8", errors="ignore")
        if "remote " in text and ("client" in text or "dev tun" in text):
            os.makedirs(CONFIG_DIR, exist_ok=True)
            safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", server["host"])
            path = os.path.join(CONFIG_DIR, f"{server['id']}-{safe_host}-{port}.ovpn")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text.strip() + "\n")
            off = path
            return off, f"OK:port={port}"
        last_error = f"not_ovpn:{resp.headers.get('Content-Type','')}:{text[:60]}"
    return "", "FAIL:download:" + (last_error or "unknown")


def _load_accounts() -> list:
    try:
        with open(ACCOUNTS_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_accounts(accounts: list) -> None:
    try:
        with open(ACCOUNTS_FILE, "w", encoding="utf-8") as fh:
            json.dump(accounts, fh, indent=2)
    except Exception as exc:
        print(f"TCPVPN provision: could not write accounts file: {exc}")


def _existing_account(accounts: list, server: dict):
    sid = str(server["id"])
    host = server["host"].strip().lower()
    for record in accounts:
        if not isinstance(record, dict):
            continue
        if str(record.get("server_id") or "") == sid:
            return record
        if str(record.get("host") or "").strip().lower() == host:
            return record
    return None


def main() -> int:
    site_user = os.environ.get("TCPVPN_SITE_USER", "").strip()
    site_pass = os.environ.get("TCPVPN_SITE_PASS", "").strip()
    vpn_user = os.environ.get("TCPVPN_VPN_USER", "").strip()
    vpn_pass = os.environ.get("TCPVPN_VPN_PASS", "").strip()
    if bool(vpn_user) != bool(vpn_pass):
        print("TCPVPN provision: give both TCPVPN_VPN_USER and TCPVPN_VPN_PASS, or leave both empty.")
        return 1
    if vpn_user and (not _ALNUM_RE.fullmatch(vpn_user) or not _ALNUM_RE.fullmatch(vpn_pass)):
        print("TCPVPN provision: username/password must be 4-12 alphanumeric.")
        return 1
    creds_mode = "fixed" if vpn_user else "auto-generated"

    servers = discover_servers()
    print(f"TCPVPN provision: discovered {len(servers)} server(s).")
    wanted = [c.strip() for c in os.environ.get("TCPVPN_PROVISION_SERVERS", "").split(",") if c.strip()]
    if wanted:
        wanted_set = set(wanted)
        servers = [s for s in servers if s["id"] in wanted_set]
    limit = int(os.environ.get("TCPVPN_PROVISION_LIMIT", "0") or "0")
    if limit > 0:
        servers = servers[:limit]
    if not servers:
        print("TCPVPN provision: no target servers.")
        return 1
    print(f"TCPVPN provision: target {len(servers)} server(s), creds={creds_mode}, mode=browser-click")
    if DRY_RUN:
        for s in servers:
            print(f"DRY-RUN server: id={s['id']} host={s['host']} page={s['page']}")
        return 0

    from seleniumbase import SB

    accounts = _load_accounts()
    ok = 0
    failed = 0
    hit_limit = False
    with SB(uc=True, xvfb=True, locale="en", ad_block=True, page_load_strategy="eager", maximize=True) as sb:
        sb.driver.get(TCPVPN_BASE_URL + "/")
        time.sleep(1.0)
        login_site(sb, site_user, site_pass)
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0"})
        try:
            for cookie in (sb.driver.get_cookies() or []):
                try:
                    session.cookies.set(cookie["name"], cookie["value"], domain=cookie.get("domain"))
                except Exception:
                    pass
        except Exception as exc:
            print(f"TCPVPN provision: cookie copy warning: {exc}")
        for index, server in enumerate(servers, 1):
            if hit_limit:
                break
            existing = _existing_account(accounts, server)
            if existing and existing.get("username") and existing.get("password"):
                username, password = existing["username"], existing["password"]
            elif vpn_user:
                username, password = vpn_user, vpn_pass
            else:
                username, password = _generate_creds()
            try:
                status = create_account(sb, server, username, password)
            except Exception as exc:
                status = f"FAIL:exception:{str(exc)[:120]}"
            download_status = ""
            if status == "OK" or status.startswith("EXISTS:"):
                ok += 1
                try:
                    path, download_status = download_config(session, server)
                except Exception as exc:
                    path, download_status = "", f"FAIL:download_error:{str(exc)[:80]}"
                record = {
                    "server_id": server["id"],
                    "host": server["host"],
                    "country": server["country"],
                    "username": username,
                    "password": password,
                    "status": status,
                    "config": path or (existing.get("config", "") if existing else ""),
                    "download": download_status,
                    "updated_unix": int(time.time()),
                }
                if existing is not None:
                    existing.update(record)
                else:
                    accounts.append(record)
                _save_accounts(accounts)
            else:
                failed += 1
            if status == "FAIL:ip_daily_limit":
                hit_limit = True
                print("TCPVPN provision: IP daily limit reached; stopping early.")
            line = f"TCPVPN PROVISION [{index}/{len(servers)}] id={server['id']} host={server['host']}: {status}"
            if download_status:
                line += f" | config: {download_status}"
            print(line, flush=True)
            time.sleep(1.0)
    print(f"TCPVPN provision summary: ok={ok} failed={failed} total={len(servers)} hit_limit={hit_limit}")
    return 0 if (ok > 0 or failed == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
