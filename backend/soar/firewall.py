"""Opt-in Windows Defender Firewall enforcement with strict safety allowlists.

Disabled by default (``SOAR_LIVE_ENFORCE=false``). When explicitly enabled by
an operator running as Administrator, blocks/unblocks external IPs via
``netsh advfirewall`` using list-form subprocess arguments (``shell=False``).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
from typing import Any
from urllib.parse import urlparse

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

_SAFE_RULE_SUFFIX_RX = re.compile(r"[^A-Za-z0-9_.-]+")


def is_live_enforcement_enabled() -> bool:
    return os.environ.get("SOAR_LIVE_ENFORCE", "false").strip().lower() in {"1", "true", "yes", "on"}


def _local_interface_ips() -> set[str]:
    ips: set[str] = set()
    if psutil is None:
        return ips
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.address:
                    clean = addr.address.split("%", 1)[0].strip()
                    try:
                        ipaddress.ip_address(clean)
                        ips.add(clean)
                    except ValueError:
                        continue
    except Exception:
        pass
    return ips


def _configured_protected_ips() -> set[str]:
    protected: set[str] = set()
    raw = os.environ.get("SOAR_PROTECTED_IPS", "")
    for item in raw.split(","):
        text = item.strip()
        if text:
            try:
                protected.add(str(ipaddress.ip_address(text)))
            except ValueError:
                continue
    # Never allow blocking the configured SentinelX remote evidence server!
    ev_url = os.environ.get("EVIDENCE_SERVER_URL", "").strip()
    if ev_url:
        host = urlparse(ev_url).hostname or ""
        if host:
            try:
                protected.add(str(ipaddress.ip_address(host)))
            except ValueError:
                try:
                    for info in socket.getaddrinfo(host, None):
                        raw_ip = info[4][0].split("%", 1)[0]
                        protected.add(str(ipaddress.ip_address(raw_ip)))
                except (OSError, ValueError):
                    pass
    return protected


def rule_name_for_ip(ip: str, direction: str) -> str:
    safe_ip = _SAFE_RULE_SUFFIX_RX.sub("_", str(ip).strip())
    dir_tag = "IN" if direction.lower() == "in" else "OUT"
    return f"SentinelSOC_Block_{dir_tag}_{safe_ip}"


class WindowsFirewallEnforcer:
    """Safely manages Windows Defender Firewall block rules for external IPs."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        protected_ips: set[str] | None = None,
        runner: Any = None,
    ) -> None:
        self._enabled = is_live_enforcement_enabled() if enabled is None else bool(enabled)
        self._extra_protected = set(protected_ips or set())
        self._runner = runner or subprocess.run

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def mode(self) -> str:
        return "live_windows_firewall" if self._enabled else "audited_simulation"

    def is_safe_to_block(self, ip: str) -> tuple[bool, str | None]:
        """Return (allowed, rejection_reason) enforcing strict anti-lockout guardrails."""
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return False, f"Invalid IP address: {ip!r}"

        if addr.is_loopback:
            return False, "Refusing to block loopback address"
        if addr.is_unspecified:
            return False, "Refusing to block unspecified address"
        if addr.is_link_local:
            return False, "Refusing to block link-local address"
        if addr.is_multicast:
            return False, "Refusing to block multicast address"
        if addr.is_reserved:
            return False, "Refusing to block reserved address"
        allow_private = os.environ.get("SOAR_ALLOW_PRIVATE_BLOCK", "false").strip().lower() in {"1", "true", "yes", "on"}
        if addr.is_private and not allow_private:
            return False, "Refusing to block private/internal IP address (set SOAR_ALLOW_PRIVATE_BLOCK=true to override)"

        canon = str(addr)
        protected = _local_interface_ips() | _configured_protected_ips() | self._extra_protected
        if canon in protected:
            return False, f"Refusing to block protected/local IP {canon}"
        return True, None

    def block_ip(self, ip: str, *, dry_run: bool = False) -> dict[str, Any]:
        """Block an IP inbound & outbound if live enforcement is enabled and safe."""
        if not self._enabled and not dry_run:
            return {"enforced": False, "mode": "audited_simulation", "ip": str(ip)}

        safe, reason = self.is_safe_to_block(ip)
        if not safe:
            return {"enforced": False, "mode": self.mode, "ip": str(ip), "blocked_by_guardrail": True, "reason": reason}

        clean_ip = str(ipaddress.ip_address(str(ip).strip()))
        commands = [
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_for_ip(clean_ip, 'in')}",
                "dir=in", "action=block", f"remoteip={clean_ip}",
            ],
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_for_ip(clean_ip, 'out')}",
                "dir=out", "action=block", f"remoteip={clean_ip}",
            ],
        ]
        if dry_run:
            return {"enforced": False, "mode": "dry_run", "ip": clean_ip, "commands": commands}

        errors: list[str] = []
        applied_names: list[str] = []
        for direction, cmd in zip(("in", "out"), commands):
            proc = self._runner(cmd, shell=False, capture_output=True, text=True, timeout=10)
            if proc.returncode != 0:
                errors.append((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())
            else:
                applied_names.append(rule_name_for_ip(clean_ip, direction))
        if errors:
            for name in applied_names:
                try:
                    self._runner(
                        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                        shell=False, capture_output=True, text=True, timeout=10,
                    )
                except Exception:
                    pass
            return {
                "enforced": False,
                "mode": self.mode,
                "ip": clean_ip,
                "error": "; ".join(errors),
            }
        return {
            "enforced": True,
            "mode": "live_windows_firewall",
            "ip": clean_ip,
            "rules": [rule_name_for_ip(clean_ip, "in"), rule_name_for_ip(clean_ip, "out")],
        }

    def unblock_ip(self, ip: str, *, dry_run: bool = False) -> dict[str, Any]:
        """Remove previously added SOC Windows Firewall block rules for an IP."""
        if not self._enabled and not dry_run:
            return {"enforced": False, "mode": "audited_simulation", "ip": str(ip)}

        try:
            clean_ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            return {"enforced": False, "mode": self.mode, "ip": str(ip), "error": f"Invalid IP: {ip!r}"}

        commands = [
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_for_ip(clean_ip, 'in')}"],
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_for_ip(clean_ip, 'out')}"],
        ]
        if dry_run:
            return {"enforced": False, "mode": "dry_run", "ip": clean_ip, "commands": commands}

        errors: list[str] = []
        for cmd in commands:
            proc = self._runner(cmd, shell=False, capture_output=True, text=True, timeout=10)
            if proc.returncode != 0:
                errors.append((proc.stderr or proc.stdout or f"exit {proc.returncode}").strip())
        if errors:
            return {
                "enforced": False,
                "mode": self.mode,
                "ip": clean_ip,
                "error": "; ".join(errors),
            }
        return {
            "enforced": True,
            "mode": "live_windows_firewall",
            "ip": clean_ip,
            "rules_removed": [rule_name_for_ip(clean_ip, "in"), rule_name_for_ip(clean_ip, "out")],
        }
