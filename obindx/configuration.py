from __future__ import annotations

from .presence import path_exists
import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR      = Path.home() / "OBindX"


_CONFIG_FILE  = _APP_DIR / "config.json"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "min_severity":      "info",
    "fail_on":           "none",
    "max_depth":         8,
    "max_files":         500,
    "max_file_bytes":    8 * 1024 * 1024,
    "check_perms":       True,
    "check_zone_files":  True,
    "follow_includes":   True,
    "min_api_key_len":   16,
    "min_soa_expire":    604800,
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
}


def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if path_exists(_CONFIG_FILE):
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False


CONFIG: Dict[str, Any] = load_config()
