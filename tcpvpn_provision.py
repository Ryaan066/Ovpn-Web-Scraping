"""Provision TCPVPN free OpenVPN accounts (one per server) with reCAPTCHA v2.

TCPVPN requires a separate account per VPN server. Account creation is gated by
reCAPTCHA v2 and a per-IP daily limit of 3 accounts, so run in small batches.

Captcha solving modes (priority order):
  - self-hosted universal-captcha-solver: set CAPTCHA_SOLVER_URL (e.g.
    http://127.0.0.1:5050) and optional CAPTCHA_API_KEY. Free, runs locally.
  - 2captcha (automated): set TWOCAPTCHA_API_KEY. Paid.
  - manual (headed browser): leave both empty; solve the captcha in the opened
    browser window within TCPVPN_MANUAL_TIMEOUT seconds.

Env vars:
  TCPVPN_VPN_USER / TCPVPN_VPN_PASS   - VPN credentials to create (4-12 alnum).
  TCPVPN_PROVISION_SERVERS            - comma-separated server ids (optional).
  TCPVPN_PROVISION_LIMIT              - max servers this run (0 = all).
  TCPVPN_CREATE_URL_TEMPLATE          - URL template with {code} (optional).
  TCPVPN_RECAPTCHA_SITE_KEY          - reCAPTCHA v2 site key (optional).
  TWOCAPTCHA_API_KEY                 - 2captcha API key (optional).
  CAPTCHA_SOLVER_URL                 - local universal-captcha-solver URL (optional).
  CAPTCHA_API_KEY                    - solver X-API-Key, if configured (optional).
  TCPVPN_MANUAL_TIMEOUT              - seconds to wait for manual solve (default 120).
  TCPVPN_PROVISIONED_FILE            - path to skip-list file (default tcpvpn_provisioned.txt).
  TCPVPN_DRY_RUN                    - if "1", only discover/print server ids.
"""

import os
import re
import sys
import time
import json

from onevpn_core.tcpvpn import list_tcpvpn_pages, BASE_URL

CREATE_URL_TEMPLATE = os.environ.get(
    "TCPVPN_CREATE_URL_TEMPLATE",
    "https://tcpvpn.com/create-secure-vpn-account?server={code}",
)
SITE_KEY = os.environ.get(
    "TCPVPN_RECAPTCHA_SITE_KEY",
    "6LdheJgUAAAAACNb49uZlcaY8ibS0rcYZ0NZQaGT",
)
MANUAL_TIMEOUT = int(os.environ.get("TCPVPN_MANUAL_TIMEOUT", "120") or "120")
PROVISIONED_FILE = os.environ.get("TCPVPN_PROVISIONED_FILE", "tcpvpn_provisioned.txt")
TWO_CAPTCHA_KEY = os.environ.get("TWOCAPTCHA_API_KEY", "").strip()
CAPTCHA_SOLVER_URL = os.environ.get("CAPTCHA_SOLVER_URL", "").strip()
CAPTCHA_API_KEY = os.environ.get("CAPTCHA_API_KEY", "").strip()
if CAPTCHA_API_KEY.lower().startswith(("http://", "https://")):
    # A URL was pasted by mistake; never send it as X-API-Key.
    CAPTCHA_API_KEY = ""
DRY_RUN = os.environ.get("TCPVPN_DRY_RUN", "").strip().lower() in {"1", "true", "yes"}

_ALNUM_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
_CREATE_LINK_RE = re.compile(r'href=["\']([^"\']*create[^"\']*account[^"\']*)["\']', re.I)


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


def _solve_2captcha(site_key: str, page_url: str, api_key: str, timeout: int = 180) -> str:
    import requests

    resp = requests.post(
        "https://2captcha.com/in.php",
        data={
            "key": api_key,
            "method": "userrecaptcha",
            "googlekey": site_key,
            "pageurl": page_url,
            "json": 1,
        },
        timeout=30,
    )
    data = resp.json()
    if data.get("status") != 1:
        raise RuntimeError(f"2captcha submit failed: {data.get('request')}")
    task_id = data["request"]
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(5)
        r = requests.get(
            "https://2captcha.com/res.php",
            params={"key": api_key, "action": "get", "id": task_id, "json": 1},
            timeout=30,
        )
        d = r.json()
        if d.get("status") == 1:
            return d["request"]
        if d.get("request") not in ("CAPCHA_NOT_READY",):
            raise RuntimeError(f"2captcha poll failed: {d.get('request')}")
    raise RuntimeError("2captcha timeout")


def _solve_local_solver(page_url: str, site_key: str, timeout: int = 180) -> str:
    """Solve reCAPTCHA v2 via a self-hosted universal-captcha-solver instance."""
    import requests

    headers = {"Content-Type": "application/json"}
    if CAPTCHA_API_KEY:
        headers["X-API-Key"] = CAPTCHA_API_KEY
    endpoint = CAPTCHA_SOLVER_URL.rstrip("/") + "/solve-recaptcha"
    resp = requests.post(
        endpoint,
        json={"url": page_url, "sitekey": site_key},
        headers=headers,
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json()
    token = data.get("token") or ""
    if not token:
        raise RuntimeError(f"solver returned no token: {str(data)[:160]}")
    return token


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
            import requests
            from onevpn_core.config import HEADERS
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


def _inject_recaptcha_token(sb, token: str) -> None:
    sb.execute_script(
        "var t=document.querySelector('[name=\"g-recaptcha-response\"]');"
        "if(t){t.value=arguments[0]; t.innerHTML=arguments[0];}"
        "var c=window.___grecaptcha_cfg;"
        "if(c && c.clients){Object.keys(c.clients).forEach(function(k){"
        "  try{c.clients[k].callback && c.clients[k].callback(arguments[0]);}catch(e){}"
        "});}",
        token,
    )


def _create_account(sb, code: str, username: str, password: str) -> str:
    create_url = CREATE_URL_TEMPLATE.format(code=code)
    try:
        sb.open(create_url)
    except Exception as exc:
        return f"FAIL:open_error:{str(exc)[:80]}"
    time.sleep(1.0)

    # daily-limit / maintenance detection
    try:
        page_text = (sb.get_page_source() or "").lower()
    except Exception:
        page_text = ""
    if any(tok in page_text for tok in ("limit reached", "maximum", "3 accounts", "too many")):
        return "FAIL:ip_daily_limit"
    if any(tok in page_text for tok in ("maintenance", "temporarily unavailable")):
        return "FAIL:maintenance"

    # solve reCAPTCHA v2
    token = ""
    if CAPTCHA_SOLVER_URL:
        try:
            token = _solve_local_solver(create_url, SITE_KEY)
        except Exception as exc:
            return f"FAIL:solver_error:{str(exc)[:120]}"
    elif TWO_CAPTCHA_KEY:
        try:
            token = _solve_2captcha(SITE_KEY, create_url, TWO_CAPTCHA_KEY)
        except Exception as exc:
            return f"FAIL:2captcha_error:{str(exc)[:120]}"
    else:
        # manual: wait for token to appear (user solves in browser)
        deadline = time.time() + MANUAL_TIMEOUT
        while time.time() < deadline:
            try:
                token = sb.execute_script(
                    "var e=document.querySelector('[name=\"g-recaptcha-response\"]');"
                    "return e ? e.value : '';"
                ) or ""
            except Exception:
                token = ""
            if token:
                break
            time.sleep(1.0)
        if not token:
            return "FAIL:manual_captcha_timeout"

    if not token:
        return "FAIL:no_captcha_token"

    # fill form
    try:
        sb.type('input[name="username"], input[name="user"], #username', username)
    except Exception:
        pass
    try:
        sb.type('input[name="password"], input[name="pass"], #password', password)
    except Exception:
        pass
    _inject_recaptcha_token(sb, token)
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
    lower = result_text.lower()
    if "success" in lower or username.lower() in lower:
        return "OK"
    if "already" in lower:
        return "EXISTS:" + result_text[:120].replace("\n", " ")
    if "invalid" in lower or "error" in lower:
        return "FAIL:server_error:" + result_text[:160].replace("\n", " ")
    return "UNKNOWN:" + result_text[:200].replace("\n", " ")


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

    mode = "local-solver" if CAPTCHA_SOLVER_URL else ("2captcha" if TWO_CAPTCHA_KEY else "manual")
    print(f"TCPVPN provision: target {len(targets)} server(s), username={vpn_user}, mode={mode}")
    if DRY_RUN:
        for c in targets:
            print("DRY-RUN server:", c)
        return 0

    from seleniumbase import SB

    ok = 0
    failed = 0
    hit_limit = False
    # headed browser only when manual; automated modes use xvfb
    use_xvfb = bool(TWO_CAPTCHA_KEY or CAPTCHA_SOLVER_URL)
    with SB(uc=True, xvfb=use_xvfb, locale="en") as sb:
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
