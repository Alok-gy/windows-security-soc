"""Lightweight .env loader used by the threat-intel package.

Avoids a hard dependency on python-dotenv in environments where it is not
installed. If python-dotenv is available it will be used; otherwise we parse
the file manually.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping


def load_env(env_path: str | os.PathLike[str] | None = None) -> Mapping[str, str]:
    """Load environment variables from a .env file without raising.

    Pure function: returns the mapping of loaded variables without touching
    ``os.environ``. Use :func:`apply_env` to publish them into the process
    environment (the application does this once at startup).
    """
    path = Path(env_path) if env_path else Path(".env")
    loaded: dict[str, str] = {}
    if not path.exists():
        return loaded
    try:
        dotenv = __import__("dotenv")
        result = dotenv.dotenv_values(path)
        for key, value in result.items():
            if value is None:
                continue
            loaded[key] = value
        return loaded
    except ImportError:
        pass
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if not key:
            continue
        loaded[key] = value
    return loaded


def apply_env(env_path: str | os.PathLike[str] | None = None) -> Mapping[str, str]:
    """Load a .env file into the process environment (without overwriting).

    This is the explicit, app-startup hook. Library code reads keys from
    ``os.environ`` (never from a .env file directly) so that unit tests stay
    hermetic; the application calls :func:`apply_env` once at startup to
    publish the developer's configured keys.
    """
    loaded = load_env(env_path)
    for key, value in loaded.items():
        os.environ.setdefault(key, value)
    return loaded
