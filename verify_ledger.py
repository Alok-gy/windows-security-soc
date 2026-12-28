"""Standalone CLI verifier for the SentinelX segmented tamper-evident evidence ledger."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backend.evidence.ledger import HAS_CRYPTOGRAPHY, verify_ledger


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify SentinelX segmented evidence ledger integrity.")
    parser.add_argument("--ledger-dir", default="evidence_ledger", help="Path to evidence ledger directory")
    parser.add_argument("--signing-key", default=None, help="HMAC-SHA256 signing key (defaults to EVIDENCE_SIGNING_KEY)")
    parser.add_argument("--public-key", default=None, help="Path to Ed25519 PEM public key (optional)")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    ed_pub = None
    if args.public_key:
        if not HAS_CRYPTOGRAPHY:
            print("ERROR: cryptography package required for --public-key", file=sys.stderr)
            return 2
        from cryptography.hazmat.primitives import serialization

        ed_pub = serialization.load_pem_public_key(Path(args.public_key).read_bytes())

    report = verify_ledger(
        args.ledger_dir,
        signing_key=args.signing_key,
        ed25519_public_key=ed_pub,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "VALID" if report.valid else "INVALID"
        print(f"SentinelX Ledger Verification: {status}")
        print(f"  Segments checked   : {report.segments_checked}")
        print(f"  Checkpoints checked: {report.checkpoints_checked}")
        print(f"  Records checked    : {report.records_checked}")
        if report.warnings:
            print("  Warnings:")
            for w in report.warnings:
                print(f"    - {w}")
        if report.errors:
            print("  Errors:")
            for err in report.errors:
                print(f"    - {err}")

    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
