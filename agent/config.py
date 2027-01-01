"""Configuration for the endpoint agent."""

from __future__ import annotations

import os
import platform
import socket
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

AGENT_VERSION = "1.0.0"
VALID_MODES = ("auto_quarantine", "auto_delete", "ask_approval")
DEFAULT_SHARED_KEY = "sentinel-agent-dev-key"


def _load_agent_env_files() -> None:
    """Load SIEM_SERVER_URL / AGENT_SHARED_KEY / AGENT_ID from local .env without overwriting existing env vars."""
    candidates = [
        Path(".env"),
        Path(__file__).resolve().parents[1] / ".env",
        Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "SentinelAgent" / ".env",
    ]
    for p in candidates:
        if not p.exists():
            continue
        try:
            for line in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    os.environ.setdefault(k, v)
        except OSError:
            continue


def _default_watch_dirs() -> list[str]:
    home = Path.home()
    candidates = [
        home / "Downloads",
        home / "Desktop",
        Path(tempfile.gettempdir()),
    ]
    dirs: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        try:
            resolved = str(c.resolve())
        except OSError:
            resolved = str(c)
        key = resolved.lower()
        if key not in seen and c.exists():
            seen.add(key)
            dirs.append(resolved)
    return dirs


def _default_exclude_dirs(quarantine_dir: str) -> list[str]:
    project_root = str(Path(__file__).resolve().parents[1])
    excludes = [project_root, quarantine_dir]
    # Also exclude Windows system directories from automatic recursive scanning
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if windir:
        excludes.extend(
            [
                str(Path(windir) / "System32"),
                str(Path(windir) / "SysWOW64"),
                str(Path(windir) / "WinSxS"),
            ]
        )
    else:
        excludes.extend(["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev"])
    return list(dict.fromkeys(excludes))


def _default_agent_id() -> str:
    host = socket.gethostname().lower().replace(" ", "-")
    return f"agent-{host}"


def _detect_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


@dataclass
class AgentConfig:
    server_url: str = "http://127.0.0.1:8000"
    agent_id: str = field(default_factory=_default_agent_id)
    shared_key: str = DEFAULT_SHARED_KEY
    hostname: str = field(default_factory=socket.gethostname)
    os_version: str = field(default_factory=lambda: f"{platform.system()} {platform.release()} ({platform.version()})")
    ip_address: str = field(default_factory=_detect_ip)
    agent_version: str = AGENT_VERSION
    watch_dirs: list[str] = field(default_factory=_default_watch_dirs)
    quarantine_dir: str = field(
        default_factory=lambda: str(Path.home() / ".sentinel_soc_agent" / "quarantine")
    )
    queue_db_path: str = field(
        default_factory=lambda: str(Path.home() / ".sentinel_soc_agent" / "agent_queue.db")
    )
    exclude_dirs: list[str] = field(default_factory=list)
    auto_mode: str = "ask_approval"
    heartbeat_interval: float = 10.0
    command_poll_interval: float = 2.0
    stabilization_timeout: float = 5.0
    stabilization_interval: float = 0.2
    max_scan_bytes: int = 50 * 1024 * 1024
    http_timeout: float = 8.0
    terminate_processes: bool = True
    use_hmac: bool = True

    def __post_init__(self) -> None:
        self.server_url = self.server_url.rstrip("/")
        if self.auto_mode not in VALID_MODES:
            self.auto_mode = "ask_approval"
        self.heartbeat_interval = max(1.0, float(self.heartbeat_interval))
        self.command_poll_interval = max(0.5, float(self.command_poll_interval))
        if not self.exclude_dirs:
            self.exclude_dirs = _default_exclude_dirs(self.quarantine_dir)
        else:
            # Always exclude quarantine dir and SIEM project dir
            q_norm = str(Path(self.quarantine_dir).resolve())
            if all(str(Path(d).resolve()).lower() != q_norm.lower() for d in self.exclude_dirs if d):
                self.exclude_dirs.append(q_norm)

    @classmethod
    def from_env(cls) -> "AgentConfig":
        _load_agent_env_files()
        raw_dirs = os.environ.get("AGENT_WATCH_DIRS", "").strip()
        watch_dirs = [d.strip() for d in raw_dirs.split(os.pathsep) if d.strip()] if raw_dirs else _default_watch_dirs()
        raw_excl = os.environ.get("AGENT_EXCLUDE_DIRS", "").strip()
        base_dir = Path(os.environ.get("AGENT_DATA_DIR") or (Path.home() / ".sentinel_soc_agent"))
        quarantine_dir = os.environ.get("AGENT_QUARANTINE_DIR", "").strip() or str(base_dir / "quarantine")
        queue_db = os.environ.get("AGENT_QUEUE_DB", "").strip() or str(base_dir / "agent_queue.db")
        exclude_dirs = [d.strip() for d in raw_excl.split(os.pathsep) if d.strip()] if raw_excl else _default_exclude_dirs(quarantine_dir)
        try:
            hb_interval = float(os.environ.get("AGENT_HEARTBEAT_INTERVAL", "10"))
        except ValueError:
            hb_interval = 10.0
        try:
            cmd_interval = float(os.environ.get("AGENT_COMMAND_POLL_INTERVAL", "2"))
        except ValueError:
            cmd_interval = 2.0
        mode = os.environ.get("AGENT_AUTO_MODE", "ask_approval").strip().lower()
        if mode not in VALID_MODES:
            mode = "ask_approval"
        return cls(
            server_url=os.environ.get("SIEM_SERVER_URL", "http://127.0.0.1:8000").strip(),
            agent_id=os.environ.get("AGENT_ID", "").strip() or _default_agent_id(),
            shared_key=os.environ.get("AGENT_SHARED_KEY", "").strip() or DEFAULT_SHARED_KEY,
            watch_dirs=watch_dirs,
            quarantine_dir=quarantine_dir,
            queue_db_path=queue_db,
            exclude_dirs=exclude_dirs,
            auto_mode=mode,
            heartbeat_interval=hb_interval,
            command_poll_interval=cmd_interval,
        )
