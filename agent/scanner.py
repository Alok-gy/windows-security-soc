"""Multi-stage local malicious file scanner with stabilization & false-positive guardrails."""

from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TEMP_DOWNLOAD_EXTENSIONS = {
    ".crdownload",
    ".part",
    ".partial",
    ".tmp",
    ".temp",
    ".opdownload",
    ".download",
    ".aria2",
    ".swp",
}

EXCLUDED_EXTENSIONS = {
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".quarantined",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".msi", ".jar", ".wsf", ".elf", ".sh", ".py",
}

LURE_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
    ".png", ".gif", ".txt", ".csv", ".zip", ".rar", ".7z", ".mp3", ".mp4",
}

# Well-known harmless EICAR test file hashes (not real malware)
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"

DEFAULT_HASH_BLOCKLIST: dict[str, dict[str, str]] = {
    EICAR_SHA256: {
        "md5": EICAR_MD5,
        "label": "EICAR-Test-File (Harmless AV Verification)",
        "severity": "critical",
    }
}

# Base64-encoded defensive regex patterns so static scanners never confuse
# this detector source file with an actual malicious script.
def _rx(b64_pattern: str) -> re.Pattern[bytes]:
    return re.compile(base64.b64decode(b64_pattern))


def _load_default_signatures() -> list[tuple[str, re.Pattern[bytes], str, int]]:
    specs: list[tuple[str, str, str, int]] = [
        ("EICAR_TEST_SIGNATURE", "RUlDQVItU1RBTkRBUkQtQU5USVZJUlVTLVRFU1QtRklMRQ==", "critical", 95),
        ("ENCODED_SHELL_EXEC", "KD9pKXBvd2Vyc2hlbGwuKigtZW5jfC1lbmNvZGVkY29tbWFuZHxmcm9tYmFzZTY0c3RyaW5nKQ==", "high", 55),
        ("REMOTE_SCRIPT_CRADLE", "KD9pKShpZXh8aW52b2tlLWV4cHJlc3Npb24pXHMqXCguKihkb3dubG9hZHN0cmluZ3x3ZWJjbGllbnR8aW52b2tlLXdlYnJlcXVlc3R8aXdyKQ==", "critical", 70),
        ("LOLBIN_URLCACHE_DL", "KD9pKWNlcnR1dGlsLiooLXVybGNhY2hlfC1zcGxpdCkuKmh0dHBzPzovLw==", "high", 55),
        ("BITS_TRANSFER_DL", "KD9pKWJpdHNhZG1pbi4qL3RyYW5zZmVyLipo dHRwcz86Ly8=".replace(" ", ""), "high", 50),
        ("HTA_REMOTE_EXEC", "KD9pKW1zaHRhXHMraHR0cHM/Oi8v".replace(" ", ""), "high", 55),
        ("SHADOW_COPY_TAMPER", "KD9pKSh2c3NhZG1pblxzK2RlbGV0ZVxzK3NoYWRvd3N8d21pY1xzK3NoYWRvd2NvcHlccytkZWxldGUp", "critical", 85),
        ("REVERSE_SHELL_PATTERN", "KD9pKSgvZGV2L3RjcC98bmNccystZVxzKy9iaW4vfGJhc2hccystaVxzKz4mfHRjcGNsaWVudFxzKlwoKQ==", "critical", 75),
        ("PERSISTENCE_RUN_KEY", "KD9pKXJlZ1xzK2FkZFxzKy4qXFxjdXJyZW50dmVyc2lvblxccnVu", "medium", 35),
    ]
    out: list[tuple[str, re.Pattern[bytes], str, int]] = []
    for name, b64p, sev, pts in specs:
        try:
            out.append((name, _rx(b64p), sev, pts))
        except Exception:
            continue
    return out


SCRIPT_SIGNATURES: list[tuple[str, re.Pattern[bytes], str, int]] = _load_default_signatures()

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class ScanResult:
    file_path: str
    file_name: str
    file_size: int
    sha256: str
    md5: str
    entropy: float
    is_malicious: bool
    verdict: str  # clean | suspicious | malicious
    severity: str  # low | medium | high | critical
    score: float  # 0..100
    matched_rules: list[str] = field(default_factory=list)
    detection_source: str = "local_heuristics"
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "file_name": self.file_name,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "md5": self.md5,
            "entropy": round(self.entropy, 3),
            "is_malicious": self.is_malicious,
            "verdict": self.verdict,
            "severity": self.severity,
            "score": round(self.score, 2),
            "matched_rules": list(self.matched_rules),
            "detection_source": self.detection_source,
            "error": self.error,
        }


def is_temp_download(path: str | Path) -> bool:
    """Return True if path looks like an incomplete browser or temporary download."""
    name = Path(path).name.lower()
    if name.startswith("~$") or name.startswith(".~lock"):
        return True
    return Path(name).suffix.lower() in TEMP_DOWNLOAD_EXTENSIONS


def is_protected_system_path(path: str | Path) -> bool:
    """Guardrail: never delete or quarantine OS-critical system binaries/directories."""
    try:
        resolved = str(Path(path).resolve()).lower()
    except OSError:
        resolved = str(path).lower()
    if os.name == "nt":
        windir = (os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows").lower().rstrip("\\")
        protected = (
            f"{windir}\\system32",
            f"{windir}\\syswow64",
            f"{windir}\\winsxs",
            f"{windir}\\explorer.exe",
            f"{windir}\\boot",
        )
        return any(resolved == p or resolved.startswith(p + "\\") for p in protected)
    protected_posix = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/boot", "/etc", "/proc", "/sys", "/dev")
    return any(resolved == p or resolved.startswith(p + "/") for p in protected_posix)


def should_exclude_path(path: str | Path, exclude_dirs: list[str] | None = None) -> bool:
    """Return True if path should be skipped due to temp extension, DB type, or excluded dirs."""
    p = Path(path)
    if is_temp_download(p):
        return True
    name_lower = p.name.lower()
    if p.suffix.lower() in EXCLUDED_EXTENSIONS:
        return True
    if name_lower.endswith((".quarantined.meta.json", ".quarantined")):
        return True
    if is_protected_system_path(p):
        return True
    if exclude_dirs:
        try:
            resolved = str(p.resolve()).lower()
        except OSError:
            resolved = str(p).lower()
        for ex in exclude_dirs:
            if not ex:
                continue
            try:
                ex_resolved = str(Path(ex).resolve()).lower().rstrip("\\/")
            except OSError:
                ex_resolved = str(ex).lower().rstrip("\\/")
            if ex_resolved and (resolved == ex_resolved or resolved.startswith(ex_resolved + os.sep)):
                return True
    return False


def wait_for_file_ready(
    path: str | Path,
    timeout: float = 5.0,
    interval: float = 0.2,
) -> bool:
    """Wait until a newly written file is unlocked and its size stops changing."""
    target = Path(path)
    deadline = time.monotonic() + max(0.2, timeout)
    last_size = -1
    stable_hits = 0
    while time.monotonic() < deadline:
        if not target.exists() or not target.is_file():
            return False
        try:
            size = target.stat().st_size
            with target.open("rb") as fh:
                fh.read(16)
            if size == last_size and size >= 0:
                stable_hits += 1
                if stable_hits >= 1:
                    return True
            else:
                last_size = size
                stable_hits = 0
        except (PermissionError, OSError):
            stable_hits = 0
        time.sleep(interval)
    try:
        if target.exists() and target.is_file():
            with target.open("rb") as fh:
                fh.read(16)
            return True
    except OSError:
        return False
    return False


def compute_hashes(path: str | Path, max_bytes: int = 50 * 1024 * 1024) -> tuple[str, str, int]:
    """Compute SHA-256 and MD5 hex digests for a file."""
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    total = 0
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            total += len(chunk)
            if total > max_bytes:
                break
    return sha.hexdigest(), md5.hexdigest(), Path(path).stat().st_size


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0..8 bits/byte)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values() if c > 0)


def has_double_extension(file_name: str) -> str | None:
    """Detect suspicious double extensions such as invoice.pdf.exe."""
    parts = [p.lower() for p in Path(file_name).name.split(".") if p]
    if len(parts) < 3:
        return None
    last = f".{parts[-1]}"
    prev = f".{parts[-2]}"
    if last in EXECUTABLE_EXTENSIONS and prev in LURE_EXTENSIONS:
        return f"double_extension:{prev}{last}"
    return None


class LocalFileScanner:
    """Stage 1 local multi-heuristic, hash blocklist, and optional YARA scanner."""

    def __init__(
        self,
        *,
        extra_blocklist: dict[str, dict[str, str]] | None = None,
        exclude_dirs: list[str] | None = None,
        max_scan_bytes: int = 50 * 1024 * 1024,
        malicious_threshold: float = 55.0,
        yara_rules_path: str | None = None,
    ) -> None:
        self.blocklist: dict[str, dict[str, str]] = {k.lower(): v for k, v in DEFAULT_HASH_BLOCKLIST.items()}
        if extra_blocklist:
            for sha, meta in extra_blocklist.items():
                self.blocklist[sha.lower()] = meta
        self.exclude_dirs = list(exclude_dirs or [])
        self.max_scan_bytes = max(1024, int(max_scan_bytes))
        self.malicious_threshold = float(malicious_threshold)
        self._yara_rules = self._load_yara_rules(yara_rules_path)

    @staticmethod
    def _load_yara_rules(rules_path: str | None) -> Any:
        if not rules_path or not Path(rules_path).exists():
            return None
        try:
            import yara  # type: ignore[import-not-found]
            return yara.compile(filepath=rules_path)
        except Exception:
            return None

    def update_blocklist(self, entries: dict[str, dict[str, str]]) -> None:
        for sha, meta in entries.items():
            if sha:
                self.blocklist[sha.lower()] = meta

    def scan_file(self, path: str | Path) -> ScanResult:
        target = Path(path)
        file_name = target.name
        try:
            sha256_hex, md5_hex, file_size = compute_hashes(target, max_bytes=self.max_scan_bytes)
        except OSError as exc:
            return ScanResult(
                file_path=str(target),
                file_name=file_name,
                file_size=0,
                sha256="",
                md5="",
                entropy=0.0,
                is_malicious=False,
                verdict="clean",
                severity="low",
                score=0.0,
                error=str(exc),
            )

        sample = b""
        try:
            with target.open("rb") as fh:
                sample = fh.read(2 * 1024 * 1024)
        except OSError:
            pass

        entropy = shannon_entropy(sample)
        score = 0.0
        severity = "low"
        matched: list[str] = []
        sources: list[str] = []

        def _raise_sev(cand: str) -> None:
            nonlocal severity
            if SEVERITY_ORDER.get(cand, 1) > SEVERITY_ORDER.get(severity, 1):
                severity = cand

        # 1. Local malicious hash blocklist
        if sha256_hex.lower() in self.blocklist:
            meta = self.blocklist[sha256_hex.lower()]
            label = meta.get("label", "Blocklisted malicious hash")
            matched.append(f"hash_blocklist:{label}")
            _raise_sev(meta.get("severity", "critical"))
            score = max(score, 95.0)
            sources.append("hash_blocklist")

        # 2. Suspicious double extension
        dbl = has_double_extension(file_name)
        if dbl:
            matched.append(dbl)
            _raise_sev("high")
            score += 55.0
            sources.append("heuristic_extension")

        # 3. High-entropy packed executable (PE / ELF)
        is_binary_exec = sample.startswith(b"MZ") or sample.startswith(b"\x7fELF")
        ext = target.suffix.lower()
        if (is_binary_exec or ext in {".exe", ".dll", ".scr", ".com"}) and entropy >= 7.2 and file_size >= 1024:
            matched.append(f"heuristic:high_entropy_packed ({entropy:.2f} bits/byte)")
            _raise_sev("high")
            score += 55.0
            sources.append("entropy_analysis")

        # 4. Script & command-pattern signatures
        for rule_name, pattern, rule_sev, rule_score in SCRIPT_SIGNATURES:
            if pattern.search(sample):
                matched.append(f"signature:{rule_name}")
                _raise_sev(rule_sev)
                score += rule_score
                if "signature_engine" not in sources:
                    sources.append("signature_engine")

        # 5. Optional YARA rules
        if self._yara_rules is not None:
            try:
                yara_hits = self._yara_rules.match(data=sample)
                for hit in yara_hits:
                    matched.append(f"yara:{hit.rule}")
                    _raise_sev("high")
                    score = max(score, 80.0)
                    if "yara" not in sources:
                        sources.append("yara")
            except Exception:
                pass

        score = min(100.0, score)
        if score >= self.malicious_threshold:
            verdict = "malicious"
            is_malicious = True
        elif score >= 30.0:
            verdict = "suspicious"
            is_malicious = False
        else:
            verdict = "clean"
            is_malicious = False

        return ScanResult(
            file_path=str(target),
            file_name=file_name,
            file_size=file_size,
            sha256=sha256_hex,
            md5=md5_hex,
            entropy=entropy,
            is_malicious=is_malicious,
            verdict=verdict,
            severity=severity,
            score=score,
            matched_rules=matched,
            detection_source="+".join(sources) if sources else "local_heuristics",
        )
