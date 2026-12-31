"""Provision TCPVPN free OpenVPN accounts (one per server) with a headed UC browser.

TCPVPN requires a separate account per VPN server. Account creation is gated by
reCAPTCHA v2 and a per-IP daily limit of 3 accounts, so run in small batches.

Captcha: the browser clicks the reCAPTCHA checkbox itself (same approach as
vpnjantit_provision.py). No external captcha API is used.

Env vars:
  TCPVPN_VPN_USER / TCPVPN_VPN_PASS   - VPN credentials to create (4-12 alnum).
  TCPVPN_PROVISION_SERVERS            - comma-separated server ids (optional).
  TCPVPN_PROVISION_LIMIT              - max servers this run (0 = all).
  TCPVPN_CREATE_URL_TEMPLATE          - URL template with {code} (optional).
  TCPVPN_RECAPTCHA_SITE_KEY           - reCAPTCHA v2 site key (optional, unused by click flow).
  TCPVPN_PROVISIONED_FILE             - path to skip-list file (default tcpvpn_provisioned.txt).
  TCPVPN_DRY_RUN                      - if "1", only discover/print server ids.
"""

import html
import os
import re
import sys
import time

from onevpn_core.tcpvpn import list_tcpvpn_pages, BASE_URL

CREATE_URL_TEMPLATE = os.environ.get(
    "TCPVPN_CREATE_URL_TEMPLATE",
    "https://tcpvpn.com/create-secure-vpn-account?server={code}",
)
PROVISIONED_FILE = os.environ.get("TCPVPN_PROVISIONED_FILE", "tcpvpn_provisioned.txt")
DRY_RUN = os.environ.get("TCPVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}

_ALNUM_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
_CREATE_LINK_RE = re.compile(r'href=["\']([^"\']*create[^"\']*account[^"\']*)["\']', re.I)

_TOKEN_JS = (
    "var e = document.querySelector('[name=\"g-recaptcha-response\"]');"
    "return e ? e.value : '';"
)
_RECAPTCHA_WIDGET_JS = "return !!document.querySelector('.g-recaptcha, iframe[src*=\"recaptcha\"]');"

GUI_CLICK_DELAY_SEC = 4.0
WAIT_PER_ATTEMPT_SEC = 16.0
MAX_ATTEMPTS = 3


def _visible_text(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html or "", flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _load_provisioned() -> set:
    out = set()
    try:
        with open(PROVISIONED_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    out.add(line)
    except FileNotFoundError:
        pass
    return out


def _save_provisioned(code: str) -> None:
    try:
        with open(PROVISIONED_FILE, "a", encoding="utf-8") as fh:
            fh.write(code + "\n")
    except Exception as exc:
        print(f"TCPVPN provision: could not update skip-list: {exc}")


def _click_recaptcha_widget(sb) -> bool:
    """Fallback: click the reCAPTCHA v2 checkbox via in-page JS + CDP mouse."""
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
        # The checkbox sits near the left edge of the reCAPTCHA anchor iframe.
        click_x = int(rect["x"] + 28)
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
                    {
                        "type": event_type,
                        "x": click_x,
                        "y": click_y,
                        "button": "left",
                        "clickCount": 1,
                    },
                )
            except Exception:
                break
    return True


def _gui_click_captcha(sb) -> bool:
    """Use SeleniumBase's OS-level (pyautogui) click for the reCAPTCHA checkbox."""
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
            # First try OS-level (pyautogui) click, which reCAPTCHA trusts more.
            if not _gui_click_captcha(sb):
                _click_recaptcha_widget(sb)
            gui_clicked = True
        time.sleep(0.5)
    return ""


def _discover_server_ids() -> list[str]:
    """Best-effort discovery of create-account server ids from tcpvpn pages."""
    ids = []
    seen = set()
    try:
        pages = list_tcpvpn_pages()
    except Exception as exc:
        print(f"TCPVPN provision: page listing failed: {exc}")
        return ids
    for page_url in pages:
        try:
            from onevpn_core.tcpvpn import _fetch_text

            html_text = _fetch_text(page_url, f"TCPVPN {page_url}")
        except Exception as exc:
            print(f"TCPVPN provision: fetch failed ({page_url}): {exc}")
            continue
        for match in _CREATE_LINK_RE.finditer(html_text or ""):
            href = match.group(1)
            # extract server id from query or last path segment
            m = re.search(r"[?&]server=([A-Za-z0-9_-]+)", href, re.I)
            if m:
                sid = m.group(1)
            else:
                sid = href.rstrip("/").split("/")[-1]
            if sid and sid not in seen:
                seen.add(sid)
                ids.append(sid)
    return ids


def _create_account(sb, code: str, username: str, password: str) -> str:
    create_url = CREATE_URL_TEMPLATE.format(code=code)
    token = ""
    attempts = []
    for _ in range(MAX_ATTEMPTS):
        try:
            sb.open(create_url)
        except Exception as exc:
            attempts.append(f"open_error:{str(exc)[:60]}")
            continue
        time.sleep(1.0)

        try:
            page_text = (sb.get_page_source() or "").lower()
        except Exception:
            page_text = ""
        if any(tok in page_text for tok in ("limit reached", "maximum", "3 accounts", "too many")):
            return "FAIL:ip_daily_limit"
        if any(tok in page_text for tok in ("maintenance", "temporarily unavailable")):
            return "FAIL:maintenance"

        try:
            has_widget = bool(sb.execute_script(_RECAPTCHA_WIDGET_JS))
        except Exception:
            has_widget = False
        token = _wait_for_recaptcha(sb)
        attempts.append(f"recaptcha={'yes' if has_widget else 'no'},token={'yes' if token else 'no'}")
        if token:
            break
    if not token:
        return "FAIL:no_recaptcha_token[" + ";".join(attempts) + "]"

    # fill form (the browser already placed the solved token in g-recaptcha-response)
    try:
        sb.type('input[name="username"], input[name="user"], #username', username)
    except Exception:
        pass
    try:
        sb.type('input[name="password"], input[name="pass"], #password', password)
    except Exception:
        pass
    time.sleep(0.5)

    # submit
    submitted = False
    for selector in ('button[type="submit"]', 'input[type="submit"]', 'button:contains("Create")', 'form button'):
        try:
            sb.click(selector)
            submitted = True
            break
        except Exception:
            continue
    if not submitted:
        try:
            sb.execute_script("document.querySelector('form').submit();")
            submitted = True
        except Exception as exc:
            return f"FAIL:submit_error:{str(exc)[:80]}"

    time.sleep(2.0)
    try:
        result_text = sb.get_page_source() or ""
    except Exception as exc:
        return f"FAIL:read_error:{str(exc)[:80]}"
    text = _visible_text(result_text)
    lower = text.lower()
    if "captcha" in lower and ("error" in lower or "invalid" in lower or "rejected" in lower):
        return "FAIL:captcha_rejected"
    if "success" in lower or username.lower() in lower:
        return "OK"
    if "already" in lower:
        return "EXISTS:" + text[:160]
    if "invalid" in lower or "error" in lower:
        return "FAIL:server_error:" + text[:160]
    return "UNKNOWN:" + text[:200]


def main() -> int:
    vpn_user = os.environ.get("TCPVPN_VPN_USER", "").strip()
    vpn_pass = os.environ.get("TCPVPN_VPN_PASS", "").strip()
    if not vpn_user or not vpn_pass:
        print("TCPVPN provision: missing TCPVPN_VPN_USER / TCPVPN_VPN_PASS.")
        return 1
    if not _ALNUM_RE.fullmatch(vpn_user) or not _ALNUM_RE.fullmatch(vpn_pass):
        print("TCPVPN provision: username/password must be 4-12 alphanumeric.")
        return 1

    wanted = [c.strip() for c in os.environ.get("TCPVPN_PROVISION_SERVERS", "").split(",") if c.strip()]
    if not wanted:
        print("TCPVPN provision: no servers given; attempting discovery...")
        wanted = _discover_server_ids()
    if not wanted:
        print("TCPVPN provision: no target servers. Set TCPVPN_PROVISION_SERVERS or enable discovery.")
        return 1

    provisioned = _load_provisioned()
    targets = [c for c in wanted if c not in provisioned]
    skipped = len(wanted) - len(targets)
    if skipped:
        print(f"TCPVPN provision: skipping {skipped} already-provisioned server(s).")

    limit = int(os.environ.get("TCPVPN_PROVISION_LIMIT", "0") or "0")
    if limit > 0:
        targets = targets[:limit]
    if not targets:
        print("TCPVPN provision: nothing to do.")
        return 0

    print(f"TCPVPN provision: target {len(targets)} server(s), username={vpn_user}, mode=browser-click")
    if DRY_RUN:
        for c in targets:
            print("DRY-RUN server:", c)
        return 0

    from seleniumbase import SB

    ok = 0
    failed = 0
    hit_limit = False
    with SB(uc=True, xvfb=True, locale="en") as sb:
        sb.open(BASE_URL + "/")
        time.sleep(1.0)
        for index, code in enumerate(targets, 1):
            if hit_limit:
                break
            try:
                status = _create_account(sb, code, vpn_user, vpn_pass)
            except Exception as exc:
                status = f"FAIL:exception:{str(exc)[:120]}"
            if status == "OK" or status.startswith("EXISTS:"):
                ok += 1
                _save_provisioned(code)
            else:
                failed += 1
            if status == "FAIL:ip_daily_limit":
                hit_limit = True
                print("TCPVPN provision: IP daily limit reached; stopping early.")
            print(f"TCPVPN PROVISION [{index}/{len(targets)}] {code}: {status}", flush=True)
            time.sleep(1.0)
    print(f"TCPVPN provision summary: ok={ok} failed={failed} total={len(targets)} hit_limit={hit_limit}")
    return 0 if (ok > 0 or failed == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
