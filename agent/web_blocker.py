"""Cross-platform idempotent hosts-file sinkhole enforcer for Remote Website Blocking."""

from __future__ import annotations

import json
import logging
import os
import platform
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

MARKER_START = "# >>> AI-SIEM MANAGED WEB BLOCKLIST START >>>"
MARKER_END = "# <<< AI-SIEM MANAGED WEB BLOCKLIST END <<<"

PROTECTED_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "msftconnecttest.com",
        "www.msftconnecttest.com",
        "msftncsi.com",
        "www.msftncsi.com",
        "windowsupdate.com",
    }
)

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None


def default_hosts_path() -> Path:
    if os.name == "nt":
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def has_hosts_write_permission(hosts_path: Path) -> bool:
    """Verify whether the current process can write to the system hosts file."""
    try:
        if not hosts_path.exists():
            return os.access(str(hosts_path.parent), os.W_OK)
        # Opening r+b tests real OS ACL / elevation without altering the file
        with hosts_path.open("r+b"):
            return True
    except (PermissionError, OSError):
        return False


def _flush_dns_cache() -> dict[str, Any]:
    system = platform.system().lower()
    commands: list[list[str]] = []
    if system == "windows":
        commands = [["ipconfig", "/flushdns"]]
    elif system == "darwin":
        commands = [["dscacheutil", "-flushcache"], ["killall", "-HUP", "mDNSResponder"]]
    else:
        commands = [["resolvectl", "flush-caches"], ["systemd-resolve", "--flush-caches"], ["nscd", "-i", "hosts"]]

    for cmd in commands:
        try:
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            if proc.returncode == 0:
                return {"flushed": True, "command": " ".join(cmd)}
        except (FileNotFoundError, OSError, subprocess.SubprocessError):
            continue
    return {"flushed": False, "command": None}


def _resolve_domain_ips(domain: str, include_subdomains: bool = True) -> set[str]:
    ips: set[str] = set()
    targets = [domain] + ([f"www.{domain}"] if include_subdomains and not domain.startswith("www.") else [])
    for host in targets:
        try:
            for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
                ip = str(info[4][0])
                if ip not in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
                    ips.add(ip)
        except OSError:
            continue
    return ips


def _build_managed_block(rules: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    seen: set[str] = set()
    for r in rules:
        domain = str(r.get("domain") or "").strip().lower().rstrip(".")
        if not domain or domain in PROTECTED_HOSTS or domain.endswith(".local"):
            continue
        include_sub = bool(r.get("include_subdomains", True))
        hosts = [domain]
        if include_sub and not domain.startswith("www."):
            hosts.append(f"www.{domain}")
        for h in hosts:
            if h in seen or h in PROTECTED_HOSTS:
                continue
            seen.add(h)
            lines.append(f"0.0.0.0 {h}")
            lines.append(f":: {h}")
    if not lines:
        return ""
    return "\n".join([MARKER_START, *lines, MARKER_END])


def _merge_hosts_content(existing: str, managed_block: str) -> str:
    """Replace only the delimited AI-SIEM managed section, preserving all user/system lines."""
    start_idx = existing.find(MARKER_START)
    end_idx = existing.find(MARKER_END)
    if start_idx != -1 and end_idx != -1 and end_idx >= start_idx:
        before = existing[:start_idx].rstrip("\r\n")
        after = existing[end_idx + len(MARKER_END) :].lstrip("\r\n")
    else:
        before = existing.rstrip("\r\n")
        after = ""

    parts: list[str] = []
    if before:
        parts.append(before)
    if managed_block:
        parts.append(managed_block)
    if after:
        parts.append(after)
    return ("\n\n".join(parts) + "\n") if parts else ""


def _write_atomic(path: Path, content: str) -> None:
    """Write hosts file safely while preserving file ACLs on Windows."""
    if os.name == "nt":
        # Direct in-place write preserves Windows System32\drivers\etc\hosts ACLs
        path.write_text(content, encoding="utf-8", newline="\r\n")
        return
    fd, tmp_name = tempfile.mkstemp(prefix=".hosts_siem_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_active_connections(target_ips: set[str]) -> list[str]:
    """Identify active established TCP connections to newly blocked IPs (best-effort)."""
    if psutil is None or not target_ips:
        return []
    matched: list[str] = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.raddr and str(conn.raddr.ip) in target_ips and conn.status == psutil.CONN_ESTABLISHED:
                matched.append(f"{conn.raddr.ip}:{conn.raddr.port} (pid={conn.pid})")
    except Exception:
        pass
    return matched


class WebsiteBlocker:
    """Manages local persisted website blocks via an idempotent managed hosts section."""

    def __init__(
        self,
        state_path: str | Path,
        *,
        hosts_path: str | Path | None = None,
        flush_dns: bool = True,
    ) -> None:
        self.state_path = Path(state_path)
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.hosts_path = Path(hosts_path) if hosts_path else default_hosts_path()
        self.flush_dns = bool(flush_dns)

    def load_rules(self) -> list[dict[str, Any]]:
        if not self.state_path.exists():
            return []
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def save_rules(self, rules: list[dict[str, Any]]) -> None:
        self.state_path.write_text(json.dumps(rules, indent=2), encoding="utf-8")

    def apply_rules(self, rules: list[dict[str, Any]], *, resolve_new_domain: str | None = None) -> dict[str, Any]:
        # Filter out protected entries defensively on the agent side too
        clean_rules: list[dict[str, Any]] = []
        seen: set[str] = set()
        for r in rules:
            dom = str(r.get("domain") or "").strip().lower().rstrip(".")
            if not dom or dom in PROTECTED_HOSTS or dom in seen:
                continue
            seen.add(dom)
            clean_rules.append({"domain": dom, "include_subdomains": bool(r.get("include_subdomains", True))})

        self.save_rules(clean_rules)

        if not has_hosts_write_permission(self.hosts_path):
            return {
                "status": "FAILED",
                "error": "Insufficient privileges (run agent as Admin/root)",
                "hosts_path": str(self.hosts_path),
                "blocked_count": len(clean_rules),
            }

        pre_ips: set[str] = set()
        if resolve_new_domain:
            pre_ips = _resolve_domain_ips(resolve_new_domain, include_subdomains=True)

        existing = self.hosts_path.read_text(encoding="utf-8", errors="replace") if self.hosts_path.exists() else ""
        managed = _build_managed_block(clean_rules)
        updated = _merge_hosts_content(existing, managed)
        _write_atomic(self.hosts_path, updated)

        dns_info = _flush_dns_cache() if self.flush_dns else {"flushed": False, "command": "skipped"}
        active_hits = _check_active_connections(pre_ips) if pre_ips else []

        return {
            "status": "APPLIED",
            "hosts_path": str(self.hosts_path),
            "blocked_count": len(clean_rules),
            "domains": [r["domain"] for r in clean_rules],
            "dns_flush": dns_info,
            "resolved_ips": sorted(pre_ips),
            "active_connections_seen": active_hits[:20],
        }

    def block_domain(self, domain: str, *, include_subdomains: bool = True) -> dict[str, Any]:
        dom = domain.strip().lower().rstrip(".")
        if not dom or dom in PROTECTED_HOSTS:
            return {"status": "FAILED", "error": f"Refusing to block protected host: {dom}"}
        rules = [r for r in self.load_rules() if str(r.get("domain") or "").lower() != dom]
        rules.append({"domain": dom, "include_subdomains": bool(include_subdomains)})
        return self.apply_rules(rules, resolve_new_domain=dom)

    def unblock_domain(self, domain: str) -> dict[str, Any]:
        dom = domain.strip().lower().rstrip(".")
        rules = [r for r in self.load_rules() if str(r.get("domain") or "").lower() != dom]
        res = self.apply_rules(rules)
        res["unblocked_domain"] = dom
        return res

    def reapply_persisted(self) -> dict[str, Any] | None:
        rules = self.load_rules()
        if not rules:
            return None
        return self.apply_rules(rules)
