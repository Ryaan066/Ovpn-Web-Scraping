"""SeleniumBase UC Mode browser wrapper with challenge handling."""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .challenge import PageState, detect_state
from .config import Settings, normalize_proxy

# If Cloudflare solves the challenge by itself, it usually takes a few seconds.
AUTO_PASS_WAIT = 10.0
# How long to wait for the page to clear after a GUI CAPTCHA click.
CLICK_RESULT_WAIT = 15.0
POLL_INTERVAL = 1.0
# Hard safety limit for the in-browser fetch (protects memory).
MAX_FETCH_BYTES = 2_000_000
# Offset from the Turnstile widget's top-left corner to the checkbox center.
TURNSTILE_CHECKBOX_OFFSET = (15.0, 23.0)


class BrowserUnavailable(RuntimeError):
    """SeleniumBase or Chrome could not be started."""


class ChallengeNotPassed(RuntimeError):
    """The Cloudflare challenge is still active after all allowed attempts."""

    def __init__(self, message: str, probe: "PageProbe | None" = None) -> None:
        super().__init__(message)
        self.probe = probe


class BrowserFetchError(RuntimeError):
    """The JavaScript fetch inside the browser failed."""


@dataclass
class PageProbe:
    state: PageState
    url: str = ""
    title: str = ""
    body: str = ""


def _is_verifying(probe: PageProbe) -> bool:
    """True while Cloudflare is checking the browser after a click."""
    body = (probe.body or "")[:200_000].lower()
    return (
        "verifying you are human" in body
        or "needs to review the security of your connection" in body
    )


@dataclass
class SessionInfo:
    user_agent: str
    cookie_header: str = field(repr=False)
    referer: str


@dataclass
class FetchResult:
    status: int
    content: bytes
    headers: dict[str, str] = field(default_factory=dict)
    via: str = "browser"


class UcBrowser:
    """Inspectable browser session. Always headed: UC Mode is detectable headless."""

    _FETCH_JS = """
    var cb = arguments[arguments.length - 1];
    var url = arguments[0];
    var maxBytes = %d;
    fetch(url, {credentials: "include", cache: "no-store", redirect: "follow"})
      .then(function (res) {
        return res.arrayBuffer().then(function (buf) {
          var bytes = new Uint8Array(buf);
          if (bytes.length > maxBytes) {
            cb({error: "response too large"});
            return;
          }
          var parts = [];
          for (var i = 0; i < bytes.length; i += 0x8000) {
            parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
          }
          var headers = {};
          res.headers.forEach(function (value, key) { headers[key] = value; });
          cb({status: res.status, ok: res.ok, headers: headers,
              body_b64: btoa(parts.join(""))});
        });
      })
      .catch(function (err) { cb({error: String(err)}); });
    """ % MAX_FETCH_BYTES

    def __init__(self, settings: Settings, logger: Any) -> None:
        self.settings = settings
        self.log = logger
        self._manager: Any = None
        self._sb: Any = None

    # ------------------------------------------------------------------ setup
    def __enter__(self) -> "UcBrowser":
        try:
            from seleniumbase import SB
        except Exception as exc:  # pragma: no cover - depends on environment
            raise BrowserUnavailable(
                f"SeleniumBase is not installed or cannot be imported: {exc}"
            ) from exc

        self.log.info("Starting headed Chrome in SeleniumBase UC Mode")
        kwargs: dict[str, Any] = {
            "uc": True,
            "headed": True,
            "xvfb": False,
            "locale": "en",
        }
        proxy_bare, _ = normalize_proxy(self.settings.proxy)
        if proxy_bare:
            kwargs["proxy"] = proxy_bare
            self.log.info("A proxy is enabled for the browser session.")
        binary = (self.settings.binary_location or "").strip()
        if binary:
            kwargs["binary_location"] = binary
        try:
            # UC Mode starts Chrome with a fresh temporary profile on every run
            # (SeleniumBase ignores user_data_dir while uc=True). Keep the other
            # signals consistent instead: fixed locale, no proxy rotation, no
            # custom User-Agent, and one session for listing and all downloads.
            # Headed mode is required: UC Mode is detectable when headless.
            # Use the current display (desktop or a manually started Xvfb) and
            # do not let SeleniumBase start its own hidden Xvfb server.
            self._manager = SB(**kwargs)
            self._sb = self._manager.__enter__()
        except Exception as exc:  # pragma: no cover - depends on environment
            raise BrowserUnavailable(
                f"Could not start Chrome in UC Mode: {exc}"
            ) from exc
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self._manager is not None:
            try:
                self._manager.__exit__(exc_type, exc, tb)
            except Exception as close_exc:
                self.log.warning("Error while closing the browser: %s", close_exc)
        self._manager = None
        self._sb = None
        return False

    def _restart_browser(self) -> None:
        """Close this browser and open a new one with a fresh profile."""
        self.log.info("Restarting the browser with a fresh session ...")
        self.__exit__(None, None, None)
        time.sleep(2.0)
        self.__enter__()

    # ---------------------------------------------------------- page probing
    def _probe(self) -> PageProbe:
        sb = self._sb
        if sb is None:
            raise BrowserUnavailable("Browser is not open")
        body = ""
        title = ""
        url = ""
        try:
            body = sb.get_page_source() or ""
        except Exception as exc:
            self.log.debug("get_page_source failed: %s", exc)
            return PageProbe(state=PageState.UNKNOWN)
        try:
            title = sb.get_title() or ""
        except Exception:
            title = ""
        try:
            url = sb.get_current_url() or ""
        except Exception:
            url = ""
        state = detect_state(title=title, body=body)
        return PageProbe(state=state, url=url, title=title, body=body)

    def _poll_until_ok(self, deadline: float) -> PageProbe:
        probe = self._probe()
        while probe.state == PageState.CHALLENGE and time.monotonic() < deadline:
            time.sleep(POLL_INTERVAL)
            probe = self._probe()
        return probe

    # ------------------------------------------------------ challenge logic
    _CAPTCHA_FUNCS = {
        "cf": "uc_gui_click_cf",
        "click": "uc_gui_click_captcha",
        "handle": "uc_gui_handle_captcha",
    }

    def _captcha_order(self) -> list[str]:
        method = self.settings.captcha_method
        if method == "none":
            return []
        if method == "auto":
            # "cf" clicks the Cloudflare Turnstile checkbox directly.
            # "click" is the generic auto-detect click.
            # "handle" (Tab + Space) is the last fallback.
            return ["cf", "click", "handle"]
        return [method]

    def _try_captcha_methods(self, deadline: float) -> PageProbe:
        sb = self._sb
        for method in self._captcha_order():
            if time.monotonic() >= deadline:
                break
            method_name = self._CAPTCHA_FUNCS.get(method, "uc_gui_click_captcha")
            func = getattr(sb, method_name, None)
            if not callable(func):
                self.log.warning(
                    "%s() is not available in this SeleniumBase version.", method_name
                )
                continue
            self.log.info("Challenge detected. Calling %s().", method_name)
            try:
                func()
            except Exception as exc:
                # Usually: headless mode, missing PyAutoGUI, or no visible CAPTCHA.
                self.log.warning("%s() failed: %s", method_name, exc)
                continue
            probe = self._poll_until_ok(
                min(deadline, time.monotonic() + CLICK_RESULT_WAIT)
            )
            if probe.state != PageState.CHALLENGE:
                return probe
            if _is_verifying(probe) and time.monotonic() < deadline:
                # Cloudflare accepted the click and is checking the browser.
                # Wait for it instead of clicking again.
                self.log.info(
                    "Cloudflare is still verifying. Waiting for the page to clear ..."
                )
                probe = self._poll_until_ok(deadline)
                if probe.state != PageState.CHALLENGE:
                    return probe
            self.log.warning("Still on the challenge page after %s().", method_name)
        return self._probe()

    def _turnstile_rect(self) -> tuple[float, float] | None:
        """Return the (x, y) viewport position of the Turnstile widget, if any."""
        sb = self._sb
        if sb is None:
            return None
        js = """
        var selectors = [
          '.cf-turnstile-wrapper',
          '[class*="cf-turnstile"]',
          'div[style*="display: grid"]',
          'iframe[src*="challenges.cloudflare.com"]'
        ];
        for (var s = 0; s < selectors.length; s++) {
          var nodes = document.querySelectorAll(selectors[s]);
          for (var i = 0; i < nodes.length; i++) {
            var r = nodes[i].getBoundingClientRect();
            if (r.width >= 180 && r.width <= 1100 && r.height >= 40 && r.height <= 160) {
              return [r.x, r.y, r.width, r.height];
            }
          }
        }
        return null;
        """
        try:
            rect = sb.execute_script(js)
        except Exception as exc:
            self.log.debug("Could not find the Turnstile widget: %s", exc)
            return None
        if not rect or len(rect) != 4:
            return None
        return float(rect[0]), float(rect[1])

    def _click_turnstile_checkbox(self) -> bool:
        """Click the Turnstile checkbox through screen coordinates.

        SeleniumBase clicks a fixed offset that can miss the checkbox on some
        challenge layouts. This uses the widget rectangle and a smooth mouse
        click at the checkbox center. It needs a real display (X11 or Xvfb).
        """
        sb = self._sb
        if sb is None:
            return False
        rect = self._turnstile_rect()
        if rect is None:
            return False
        try:
            window = sb.driver.get_window_rect()
            inner_height = sb.execute_script("return window.innerHeight;")
            x = float(window["x"]) + rect[0] + TURNSTILE_CHECKBOX_OFFSET[0]
            y = (
                float(window["y"])
                + float(window["height"])
                - float(inner_height)
                + rect[1]
                + TURNSTILE_CHECKBOX_OFFSET[1]
            )
            import pyautogui

            pyautogui.moveTo(x, y, duration=0.35)
            time.sleep(0.1)
            pyautogui.click()
        except Exception as exc:
            self.log.debug("Coordinate-based Turnstile click failed: %s", exc)
            return False
        self.log.info(
            "Clicked the Turnstile checkbox at screen (%.0f, %.0f).", x, y
        )
        return True

    # ------------------------------------------------- clearance cookie cache
    def _allowed_cookie_domain(self, domain: str) -> bool:
        host = (domain or "").lstrip(".").lower()
        return host in {h.lower() for h in self.settings.allowed_hosts}

    def _load_clearance(self) -> dict[str, Any] | None:
        path = self.settings.clearance_file
        try:
            if not path.is_file():
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            self.log.debug("Could not read the saved clearance: %s", exc)
            return None
        if not isinstance(data, dict):
            return None
        cookies = data.get("cookies")
        if not isinstance(cookies, list) or not cookies:
            return None
        return data

    def _clear_clearance(self) -> None:
        try:
            self.settings.clearance_file.unlink(missing_ok=True)
        except OSError:
            pass

    def _apply_saved_clearance(self) -> bool:
        """Put saved Cloudflare cookies back before the first navigation."""
        settings = self.settings
        sb = self._sb
        if not settings.reuse_cookies or sb is None:
            return False
        data = self._load_clearance()
        if data is None:
            return False
        try:
            current_ua = sb.get_user_agent() or ""
            saved_ua = str(data.get("user_agent") or "")
            if current_ua and saved_ua and current_ua != saved_ua:
                self.log.info(
                    "Saved clearance came from another browser version. Starting fresh."
                )
                return False
            driver = sb.driver
            driver.execute_cdp_cmd("Network.enable", {})
            restored = 0
            for cookie in data["cookies"]:
                if not isinstance(cookie, dict) or not cookie.get("name"):
                    continue
                domain = str(cookie.get("domain") or "")
                if not self._allowed_cookie_domain(domain):
                    continue
                params: dict[str, Any] = {
                    "name": str(cookie["name"]),
                    "value": str(cookie.get("value") or ""),
                    "domain": domain,
                    "path": str(cookie.get("path") or "/"),
                    "secure": bool(cookie.get("secure", True)),
                    "httpOnly": bool(cookie.get("httpOnly", False)),
                }
                if cookie.get("session") is False and cookie.get("expires"):
                    params["expires"] = float(cookie["expires"])
                try:
                    driver.execute_cdp_cmd("Network.setCookie", params)
                    restored += 1
                except Exception as exc:
                    self.log.debug(
                        "Could not restore cookie %s: %s", params["name"], exc
                    )
        except Exception as exc:
            self.log.debug("Could not apply the saved clearance: %s", exc)
            return False
        if restored:
            self.log.info("Restored %d saved Cloudflare cookie(s).", restored)
        return restored > 0

    def _save_clearance(self) -> None:
        """Save the Cloudflare cookies so the next run can skip the challenge."""
        settings = self.settings
        sb = self._sb
        if not settings.reuse_cookies or sb is None:
            return
        try:
            driver = sb.driver
            driver.execute_cdp_cmd("Network.enable", {})
            raw = driver.execute_cdp_cmd("Network.getAllCookies", {})
            cookies = [
                {
                    "name": c.get("name"),
                    "value": c.get("value"),
                    "domain": c.get("domain"),
                    "path": c.get("path", "/"),
                    "secure": c.get("secure", True),
                    "httpOnly": c.get("httpOnly", False),
                    "session": c.get("session", True),
                    "expires": c.get("expires"),
                }
                for c in (raw.get("cookies") or [])
                if isinstance(c, dict)
                and c.get("name")
                and self._allowed_cookie_domain(str(c.get("domain") or ""))
            ]
            if not cookies:
                return
            payload = {
                "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "user_agent": sb.get_user_agent() or "",
                "cookies": cookies,
            }
            path = settings.clearance_file
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
            self.log.info("Saved Cloudflare session cookies for the next run.")
        except Exception as exc:
            self.log.debug("Could not save the clearance cookies: %s", exc)

    def open_listing(self, url: str) -> PageProbe:
        """Open the listing page with uc_open_with_reconnect and pass the challenge."""
        if self._sb is None:
            raise BrowserUnavailable("Browser is not open")

        rounds = max(1, self.settings.max_challenge_rounds)
        last = PageProbe(state=PageState.UNKNOWN)

        for round_no in range(1, rounds + 1):
            if round_no > 1:
                self._restart_browser()
            sb = self._sb
            if sb is None:
                raise BrowserUnavailable("Browser is not open")
            self.log.info("Opening listing page (attempt %d/%d): %s", round_no, rounds, url)
            used_saved = self._apply_saved_clearance() if round_no == 1 else False
            try:
                sb.uc_open_with_reconnect(url, reconnect_time=self.settings.reconnect_time)
            except Exception as exc:
                self.log.warning("uc_open_with_reconnect() failed: %s", exc)
                last = PageProbe(state=PageState.UNKNOWN)
                time.sleep(2.0)
                continue

            sb.sleep(1.5)
            deadline = time.monotonic() + self.settings.challenge_timeout

            # 1) Give Cloudflare a short chance to clear the page by itself.
            probe = self._poll_until_ok(
                min(deadline, time.monotonic() + AUTO_PASS_WAIT)
            )

            # 2) If a clickable challenge is still visible, use the GUI helpers.
            if probe.state == PageState.CHALLENGE:
                self.log.warning(
                    "Cloudflare challenge is visible (title=%r).", probe.title
                )
                probe = self._try_captcha_methods(deadline)

            # 3) Some Turnstile layouts miss the built-in click offset. Try one
            #    direct click on the checkbox center before giving up.
            if (
                probe.state == PageState.CHALLENGE
                and self.settings.captcha_method in ("auto", "click")
                and time.monotonic() < deadline
                and self._click_turnstile_checkbox()
            ):
                probe = self._poll_until_ok(
                    min(deadline, time.monotonic() + CLICK_RESULT_WAIT)
                )

            last = probe
            if probe.state == PageState.OK:
                self.log.info(
                    "Listing page is ready. title=%r url=%s", probe.title, probe.url
                )
                self._save_clearance()
                return probe

            if used_saved:
                # The saved cookies did not pass. Remove them so the next run
                # starts with a clean session.
                self.log.warning("Saved cookies did not pass the challenge. Discarding them.")
                self._clear_clearance()

            self.log.warning(
                "Page not ready after attempt %d (state=%s, title=%r).",
                round_no,
                probe.state.value,
                probe.title,
            )

        self._save_debug(last, "listing_failed")
        raise ChallengeNotPassed(
            "Could not get a clean listing page. Last state: "
            f"{last.state.value}. Nothing was downloaded.",
            last,
        )

    # ----------------------------------------------------------- session data
    def session_info(self) -> SessionInfo:
        """Copy the browser's current identity for the requests fallback."""
        sb = self._sb
        user_agent = ""
        cookie_header = ""
        if sb is None:
            return SessionInfo("", "", self.settings.listing_url)
        try:
            user_agent = sb.get_user_agent() or ""
        except Exception as exc:
            self.log.warning("Could not read the user agent: %s", exc)
        try:
            cookies = sb.get_cookies() or []
            cookie_header = "; ".join(
                f"{cookie['name']}={cookie['value']}"
                for cookie in cookies
                if cookie.get("name")
            )
        except Exception as exc:
            self.log.warning("Could not read cookies: %s", exc)
        return SessionInfo(
            user_agent=user_agent,
            cookie_header=cookie_header,
            referer=self.settings.listing_url,
        )

    # --------------------------------------------------------- in-page fetch
    def fetch_via_browser(self, url: str) -> FetchResult:
        """Fetch a file with the page's own fetch() call (browser cookies + TLS)."""
        sb = self._sb
        if sb is None:
            raise BrowserFetchError("Browser is not open")
        try:
            sb.driver.set_script_timeout(self.settings.request_timeout + 5)
        except Exception:
            pass
        try:
            raw = sb.execute_async_script(self._FETCH_JS, url)
        except Exception as exc:
            raise BrowserFetchError(f"In-browser fetch failed: {exc}") from exc

        if not isinstance(raw, dict):
            raise BrowserFetchError("In-browser fetch returned an unexpected value")
        if raw.get("error"):
            raise BrowserFetchError(f"In-browser fetch failed: {raw['error']}")
        try:
            content = base64.b64decode(raw.get("body_b64") or "")
        except Exception as exc:
            raise BrowserFetchError(f"Could not decode the fetch response: {exc}") from exc

        headers = {
            str(key).lower(): str(value)
            for key, value in (raw.get("headers") or {}).items()
        }
        return FetchResult(
            status=int(raw.get("status") or 0),
            content=content,
            headers=headers,
            via="browser",
        )

    # ------------------------------------------------------------ debug info
    def _save_debug(self, probe: PageProbe, tag: str) -> None:
        try:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            base = self.settings.debug_dir / f"{stamp}_{tag}"
            base.parent.mkdir(parents=True, exist_ok=True)
            base.with_suffix(".html").write_text(
                probe.body or "", encoding="utf-8", errors="replace"
            )
            if self._sb is not None:
                try:
                    self._sb.save_screenshot(str(base.with_suffix(".png")))
                except Exception:
                    pass
            self.log.info("Saved debug page: %s.html", base)
        except Exception as exc:
            self.log.debug("Could not save debug artifacts: %s", exc)
