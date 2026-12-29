"""Small JSON state store: downloaded files and the last download time."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


def _fresh_state() -> dict[str, Any]:
    return {
        "version": 1,
        "last_download_ts": None,
        "source_last_ts": {},
        "files": {},
    }


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return _fresh_state()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return _fresh_state()
        if not isinstance(data, dict):
            return _fresh_state()

        result = _fresh_state()
        result["version"] = data.get("version", 1)
        last_ts = data.get("last_download_ts")
        if isinstance(last_ts, (int, float)) and last_ts > 0:
            result["last_download_ts"] = float(last_ts)
        source_ts = data.get("source_last_ts")
        if isinstance(source_ts, dict):
            result["source_last_ts"] = {
                str(key): float(value)
                for key, value in source_ts.items()
                if isinstance(value, (int, float)) and value > 0
            }
        files = data.get("files")
        if isinstance(files, dict):
            result["files"] = files
        return result

    def save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.path.with_name(self.path.name + ".tmp")
        temp_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        os.replace(temp_path, self.path)
