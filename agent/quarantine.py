"""Safe file quarantine (encrypted vault + permission stripping), deletion, restore, and process kill."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scanner import is_protected_system_path

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None

try:
    from cryptography.fernet import Fernet
    HAS_FERNET = True
except ImportError:  # pragma: no cover
    HAS_FERNET = False
    Fernet = None  # type: ignore[assignment]


def _derive_fernet_key(secret: str) -> bytes:
    digest = hashlib.sha256(f"sentinel-quarantine:{secret}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _xor_keystream(data: bytes, secret: str, nonce: bytes) -> bytes:
    out = bytearray(len(data))
    key = secret.encode("utf-8")
    counter = 0
    pos = 0
    while pos < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        take = min(len(block), len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ block[i]
        pos += take
        counter += 1
    return bytes(out)


def _encrypt_bytes(data: bytes, secret: str) -> tuple[str, bytes]:
    if HAS_FERNET and Fernet is not None:
        cipher = Fernet(_derive_fernet_key(secret))
        return "fernet", cipher.encrypt(data)
    nonce = os.urandom(16)
    return "sha256-ctr", nonce + _xor_keystream(data, secret, nonce)


def _decrypt_bytes(method: str, payload: bytes, secret: str) -> bytes:
    if method == "fernet" and HAS_FERNET and Fernet is not None:
        cipher = Fernet(_derive_fernet_key(secret))
        return cipher.decrypt(payload)
    if method == "sha256-ctr":
        nonce, ct = payload[:16], payload[16:]
        return _xor_keystream(ct, secret, nonce)
    raise ValueError(f"Unsupported quarantine encryption method: {method}")


def _strip_execute_permissions(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR)
    except OSError:
        pass
    if os.name == "nt":
        try:
            username = os.environ.get("USERNAME", "")
            if username:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:R"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
        except Exception:
            pass


def _make_writable(path: Path) -> None:
    if os.name == "nt":
        try:
            subprocess.run(
                ["icacls", str(path), "/reset"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3,
                check=False,
            )
            username = os.environ.get("USERNAME", "")
            if username:
                subprocess.run(
                    ["icacls", str(path), "/grant:r", f"{username}:F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
        except Exception:
            pass
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def terminate_processes_for_path(file_path: str | Path) -> list[int]:
    """Terminate any non-system active process spawned from or executing ``file_path``."""
    if psutil is None:
        return []
    try:
        target = str(Path(file_path).resolve()).lower()
    except OSError:
        target = str(file_path).lower()
    my_pid = os.getpid()
    killed: list[int] = []
    for proc in psutil.process_iter(["pid", "exe", "cmdline"]):
        try:
            pid = int(proc.info.get("pid") or 0)
            if pid <= 4 or pid == my_pid:
                continue
            exe = str(proc.info.get("exe") or "").lower()
            cmdline = " ".join(str(x) for x in (proc.info.get("cmdline") or [])).lower()
            if (exe and exe == target) or (target and len(target) > 6 and target in cmdline):
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except psutil.TimeoutExpired:
                    proc.kill()
                killed.append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return killed


class QuarantineManager:
    """Manages encrypted .quarantined file vaulting, permanent deletion, restore, and purge."""

    def __init__(self, quarantine_dir: str | Path, secret: str) -> None:
        self.quarantine_dir = Path(quarantine_dir)
        self.secret = secret
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def quarantine_file(
        self,
        file_path: str | Path,
        *,
        sha256: str = "",
        reason: str = "Malicious file detected",
        kill_processes: bool = True,
    ) -> dict[str, Any]:
        src = Path(file_path)
        if is_protected_system_path(src):
            raise PermissionError(f"Refusing to quarantine protected system path: {src}")
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"File not found for quarantine: {src}")

        killed_pids = terminate_processes_for_path(src) if kill_processes else []
        raw_bytes = src.read_bytes()
        if not sha256:
            sha256 = hashlib.sha256(raw_bytes).hexdigest()

        method, encrypted = _encrypt_bytes(raw_bytes, self.secret)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in src.name)[:80]
        vault_name = f"{stamp}_{uuid.uuid4().hex[:8]}_{safe_name}.quarantined"
        vault_path = self.quarantine_dir / vault_name

        envelope = {
            "version": 1,
            "method": method,
            "original_path": str(src.resolve()),
            "original_name": src.name,
            "sha256": sha256,
            "reason": reason,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
            "killed_pids": killed_pids,
            "payload_b64": base64.b64encode(encrypted).decode("ascii"),
        }
        vault_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        _strip_execute_permissions(vault_path)

        _make_writable(src)
        src.unlink()

        return {
            "status": "quarantined",
            "original_path": envelope["original_path"],
            "quarantine_path": str(vault_path),
            "sha256": sha256,
            "encryption": method,
            "killed_pids": killed_pids,
            "quarantined_at": envelope["quarantined_at"],
        }

    def delete_file(
        self,
        file_path: str | Path,
        *,
        kill_processes: bool = True,
    ) -> dict[str, Any]:
        src = Path(file_path)
        if is_protected_system_path(src):
            raise PermissionError(f"Refusing to delete protected system path: {src}")
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"File not found for deletion: {src}")

        killed_pids = terminate_processes_for_path(src) if kill_processes else []
        resolved = str(src.resolve())
        _make_writable(src)
        src.unlink()
        return {
            "status": "deleted",
            "original_path": resolved,
            "quarantine_path": None,
            "killed_pids": killed_pids,
            "deleted_at": datetime.now(timezone.utc).isoformat(),
        }

    def restore_file(self, quarantine_path: str | Path, target_path: str | Path | None = None) -> dict[str, Any]:
        qpath = Path(quarantine_path)
        if not qpath.exists():
            raise FileNotFoundError(f"Quarantined artifact not found: {qpath}")
        _make_writable(qpath)
        envelope = json.loads(qpath.read_text(encoding="utf-8"))

        dest = Path(target_path or envelope["original_path"])
        if is_protected_system_path(dest):
            raise PermissionError(f"Refusing to restore to protected system path: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        encrypted = base64.b64decode(envelope["payload_b64"].encode("ascii"))
        plaintext = _decrypt_bytes(envelope["method"], encrypted, self.secret)
        dest.write_bytes(plaintext)

        _make_writable(qpath)
        qpath.unlink(missing_ok=True)
        return {
            "status": "restored",
            "restored_path": str(dest),
            "sha256": envelope.get("sha256"),
            "restored_at": datetime.now(timezone.utc).isoformat(),
        }

    def purge_file(self, quarantine_path: str | Path) -> dict[str, Any]:
        qpath = Path(quarantine_path)
        if not qpath.exists():
            return {"status": "purged", "quarantine_path": str(qpath), "already_missing": True}
        _make_writable(qpath)
        qpath.unlink()
        return {
            "status": "purged",
            "quarantine_path": str(qpath),
            "already_missing": False,
            "purged_at": datetime.now(timezone.utc).isoformat(),
        }
