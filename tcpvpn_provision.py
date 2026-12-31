"""Provision TCPVPN free OpenVPN accounts (one per server) and save config files.

Real site flow (tcpvpn.com):
  1. Country page lists servers; each create form posts `server=<id>` to
     /create-secure-vpn-account and returns a form with `serverid`, `username`,
     `password`, a reCAPTCHA v2 widget and a `create` button.
  2. Optional point-account login at /login-point (username + password) so each
     created account earns 1 point.
  3. Config download posts `server=<host>`, `nama=<host>`, `port=<port>`,
     `downloadconfig=` to /download-config/generate-config.php.

Captcha: the browser clicks the reCAPTCHA checkbox itself (like
vpnjantit_provision.py). No external captcha API is used.

Env vars:
  TCPVPN_SITE_USER / TCPVPN_SITE_PASS  - optional point-account login.
  TCPVPN_VPN_USER / TCPVPN_VPN_PASS    - base username (4-12 alnum) / password
                                         (4-12 alnum) to create per server.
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
import sys
import time

import requests

from onevpn_core.tcpvpn import BASE_URL, _fetch_text

COUNTRY_PAGES = [
    BASE_URL + "/vpn-server-continent-asia",
    BASE_URL + "/free-vpn-server-continent-europe",
    BASE_URL + "/free-vpn-server-continent-america",
    BASE_URL + "/free-vpn-server-continent-australia",
    BASE_URL + "/free-vpn-africa-server",
]
CREATE_POST_URL = BASE_URL + "/create-secure-vpn-account"
DOWNLOAD_POST_URL = BASE_URL + "/download-config/generate-config.php"
LOGIN_URL = BASE_URL + "/login-point"
CONFIG_DIR = os.environ.get("TCPVPN_CONFIG_DIR", "tcpvpn_configs")
ACCOUNTS_FILE = os.environ.get("TCPVPN_ACCOUNTS_FILE", "tcpvpn_accounts.json")
DRY_RUN = os.environ.get("TCPVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}
DOWNLOAD_PORTS = [443, 1194, 143]

_ALNUM_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
_COUNTRY_LINK_RE = re.compile(r'href=["\']https://tcpvpn\.com/(vpn-server-[A-Za-z0-9_-]+)["\']', re.I)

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


def discover_servers() -> list[dict]:
    """Return [{'id','host','country','page'}] discovered from tcpvpn country pages."""
    country_pages = []
    seen_pages = set()
    for hub in COUNTRY_PAGES:
        try:
            hub_html = _fetch_text(hub, f"TCPVPN {hub}")
        except Exception as exc:
            print(f"TCPVPN discover: hub failed ({hub}): {exc}")
            continue
        for match in _COUNTRY_LINK_RE.finditer(hub_html or ""):
            slug = match.group(1)
            url = BASE_URL + "/" + slug
            if url not in seen_pages:
                seen_pages.add(url)
                country_pages.append(url)
    servers = []
    seen_ids = set()
    for page in country_pages:
        try:
            page_html = _fetch_text(page, f"TCPVPN {page}")
        except Exception as exc:
            print(f"TCPVPN discover: page failed ({page}): {exc}")
            continue
        for match in re.finditer(
            r"(?is)<form[^>]*action=['\"]https://tcpvpn\.com/create-secure-vpn-account['\"][^>]*>\s*"
            r"<input[^>]*name=['\"]server['\"][^>]*value=['\"](\d+)['\"]",
            page_html or "",
        ):
            server_id = match.group(1)
            if server_id in seen_ids:
                continue
            context = (page_html or "")[max(0, match.start() - 2500):match.start()]
            host_match = re.search(r"IP VPN:\s*</strong>\s*([A-Za-z0-9.-]+)", context)
            host = host_match.group(1) if host_match else ""
            if not host:
                host_match = re.search(r"IP VPN[^A-Za-z0-9]+([A-Za-z0-9.-]+\.tcpvpn\.com)", context)
                host = host_match.group(1) if host_match else ""
            title_match = re.findall(r"<h3[^>]*>(.*?)</h3>", context, flags=re.S)
            country = _visible_text(title_match[-1]) if title_match else ""
            if not host:
                continue
            seen_ids.add(server_id)
            servers.append({"id": server_id, "host": host, "country": country, "page": page})
    return servers


def _click_recaptcha_widget(sb) -> bool:
    iframe = None
    for selector in ("iframe[src*='recaptcha']", "iframe[title*='reCAPTCHA']", "iframe"):
        try:
            iframe = sb.driver.find_element("css selector", selector)
            break
        except Exception:
            iframe = None
    if iframe is None:
        return False
    try:
        rect = iframe.rect
        click_x = int(rect["x"] + rect["width"] / 2)
        click_y = int(rect["y"] + rect["height"] / 2)
    except Exception:
        click_x = click_y = 0
    try:
        sb.driver.switch_to.frame(iframe)
        sb.driver.execute_script(
            "var e=document.querySelector('#recaptcha-anchor,.recaptcha-checkbox-border,[role=checkbox],body');"
            "if(e){e.click();}"
        )
        sb.driver.switch_to.parent_frame()
    except Exception:
        try:
            sb.driver.switch_to.parent_frame()
        except Exception:
            pass
    if click_x and click_y:
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            try:
                sb.driver.execute_cdp_cmd(
                    "Input.dispatchMouseEvent",
                    {"type": event_type, "x": click_x, "y": click_y, "button": "left", "clickCount": 1},
                )
            except Exception:
                break
    return True


def _gui_click_captcha(sb) -> bool:
    for method_name in ("uc_gui_click_captcha", "uc_gui_click_cf"):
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


def _wait_for_recaptcha(sb, timeout_sec: float = WAIT_PER_ATTEMPT_SEC) -> str:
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
            if not _gui_click_captcha(sb):
                _click_recaptcha_widget(sb)
            gui_clicked = True
        time.sleep(0.5)
    return ""


def login_site(sb, site_user: str, site_pass: str) -> bool:
    if not site_user or not site_pass:
        return False
    try:
        sb.open(LOGIN_URL)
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
        sb.open(server["page"])
    except Exception as exc:
        return f"FAIL:open_error:{str(exc)[:80]}"
    time.sleep(1.0)
    try:
        sb.execute_script(
            "var forms=[].slice.call(document.forms);"
            "var f=forms.find(function(x){return (x.action||'').indexOf('create-secure-vpn-account')>-1 && "
            "x.querySelector('input[name=server][value=\"%s\"]');});"
            "if(!f){return false;} f.submit(); return true;" % server_id
        )
    except Exception as exc:
        return f"FAIL:create_form_error:{str(exc)[:80]}"
    time.sleep(2.0)
    try:
        page = sb.get_page_source() or ""
    except Exception as exc:
        return f"FAIL:read_create_page:{str(exc)[:80]}"
    lower_page = page.lower()
    if "max" in lower_page and "3 account" in lower_page:
        return "FAIL:ip_daily_limit"
    if "serverid" not in lower_page:
        return "FAIL:create_form_missing:" + _visible_text(page)[:120]

    token = _wait_for_recaptcha(sb)
    if not token:
        return "FAIL:no_recaptcha_token"

    try:
        sb.type("input[name='username']", username)
        sb.type("input[name='password']", password)
        time.sleep(0.4)
        sb.click("button[name='create']")
    except Exception as exc:
        return f"FAIL:fill_submit_error:{str(exc)[:100]}"
    time.sleep(2.5)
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
    return "UNKNOWN:" + text[:200]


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
                    "Referer": BASE_URL + "/create-secure-vpn-account",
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


def main() -> int:
    site_user = os.environ.get("TCPVPN_SITE_USER", "").strip()
    site_pass = os.environ.get("TCPVPN_SITE_PASS", "").strip()
    vpn_user = os.environ.get("TCPVPN_VPN_USER", "").strip()
    vpn_pass = os.environ.get("TCPVPN_VPN_PASS", "").strip()
    if not vpn_user or not vpn_pass:
        print("TCPVPN provision: missing TCPVPN_VPN_USER / TCPVPN_VPN_PASS.")
        return 1
    if not _ALNUM_RE.fullmatch(vpn_user) or not _ALNUM_RE.fullmatch(vpn_pass):
        print("TCPVPN provision: username/password must be 4-12 alphanumeric.")
        return 1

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
    print(f"TCPVPN provision: target {len(servers)} server(s), username={vpn_user}, mode=browser-click")
    if DRY_RUN:
        for s in servers:
            print(f"DRY-RUN server: id={s['id']} host={s['host']} page={s['page']}")
        return 0

    from seleniumbase import SB

    accounts = _load_accounts()
    ok = 0
    failed = 0
    hit_limit = False
    with SB(uc=True, xvfb=True, locale="en") as sb:
        sb.open(BASE_URL + "/")
        time.sleep(1.0)
        login_site(sb, site_user, site_pass)
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0"})
        for cookie in (sb.driver.get_cookies() or []):
            try:
                session.cookies.set(cookie["name"], cookie["value"], domain=cookie.get("domain"))
            except Exception:
                pass
        for index, server in enumerate(servers, 1):
            if hit_limit:
                break
            try:
                status = create_account(sb, server, vpn_user, vpn_pass)
            except Exception as exc:
                status = f"FAIL:exception:{str(exc)[:120]}"
            download_status = ""
            if status == "OK" or status.startswith("EXISTS:"):
                ok += 1
                try:
                    path, download_status = download_config(session, server)
                except Exception as exc:
                    path, download_status = "", f"FAIL:download_error:{str(exc)[:80]}"
                accounts.append({
                    "server_id": server["id"],
                    "host": server["host"],
                    "country": server["country"],
                    "username": vpn_user,
                    "password": vpn_pass,
                    "config": path,
                    "download": download_status,
                })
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
