"""Validation and atomic saving of .ovpn configuration files."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,98}\.ovpn$")

_HTML_MARKERS = (
    "<!doctype html",
    "<html",
    "<head",
    "<body",
    "<title>just a moment",
    "challenge-platform",
    "<script",
)


@dataclass
class ValidationResult:
    ok: bool
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    remote_count: int = 0
    has_inline_ca: bool = False
    has_auth_user_pass: bool = False


def _scan_directives(text: str) -> tuple[list[tuple[str, str]], set[str]]:
    """Return top-level (token, rest) pairs and inline block tag names.

    Content inside inline blocks such as <ca>...</ca>, <cert>...</cert>,
    <key>...</key> is skipped. The <connection> block is treated as a
    container so directives inside it are still read.
    """
    directives: list[tuple[str, str]] = []
    inline_tags: set[str] = set()
    in_block: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if in_block is not None:
            if line.lower().startswith(f"</{in_block}>"):
                in_block = None
            continue

        if line.startswith("<") and line.endswith(">"):
            tag = line[1:-1].strip().split()[0].lower() if line[1:-1].strip() else ""
            if tag and not line.startswith("</"):
                inline_tags.add(tag)
                if tag != "connection":
                    in_block = tag
            continue

        if line.startswith("#") or line.startswith(";"):
            continue

        pieces = line.split(maxsplit=1)
        token = pieces[0]
        rest = pieces[1].strip() if len(pieces) > 1 else ""
        directives.append((token, rest))

    return directives, inline_tags


def validate_ovpn(content: bytes, *, min_bytes: int = 80, max_bytes: int = 262_144) -> ValidationResult:
    """Check that bytes look like a real client OpenVPN configuration."""
    size = len(content)
    if size < min_bytes:
        return ValidationResult(False, f"file is too small ({size} bytes)")
    if size > max_bytes:
        return ValidationResult(False, f"file is too large ({size} bytes)")
    if b"\x00" in content:
        return ValidationResult(False, "file contains binary data")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return ValidationResult(False, "file is not valid UTF-8 text")

    lowered = text.lower()
    for marker in _HTML_MARKERS:
        if marker in lowered:
            return ValidationResult(
                False, f"content looks like an HTML or challenge page (found {marker!r})"
            )

    directives, inline_tags = _scan_directives(text)
    tokens = {token.lower() for token, _ in directives}
    remotes = [rest for token, rest in directives if token.lower() == "remote"]

    if not any(rest for rest in remotes):
        return ValidationResult(False, "missing 'remote' directive")
    if "dev" not in tokens:
        return ValidationResult(False, "missing 'dev' directive")
    if not ({"client", "tls-client"} & tokens):
        return ValidationResult(False, "missing 'client' or 'tls-client' directive")

    warnings: list[str] = []
    if "proto" not in tokens:
        warnings.append("no 'proto' directive found")
    if not ({"ca"} & inline_tags) and "ca" not in tokens:
        warnings.append("no CA certificate reference found")

    return ValidationResult(
        ok=True,
        warnings=warnings,
        remote_count=len(remotes),
        has_inline_ca="ca" in inline_tags,
        has_auth_user_pass="auth-user-pass" in tokens,
    )


def save_ovpn(
    content: bytes,
    output_dir: Path,
    filename: str,
    *,
    overwrite: bool = False,
) -> Path:
    """Write a validated config atomically and return its final path."""
    if ".." in filename or not FILENAME_RE.fullmatch(filename):
        raise ValueError(f"Unsafe file name: {filename!r}")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    destination = output_dir / filename

    if destination.exists() and not overwrite:
        raise FileExistsError(f"File already exists: {destination}")

    temp_path = destination.with_name(f".{filename}.{os.getpid()}.part")
    try:
        with open(temp_path, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        os.replace(temp_path, destination)
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

    return destination
