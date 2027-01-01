"""ML-assisted Phishing, Typosquatting & DGA Risk Detector for Remote Website Blocking."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from .web_filter import normalize_domain

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "zip", "mov", "tk", "ml", "ga", "cf", "gq",
    "support", "login", "secure", "cam", "icu", "buzz", "rest", "cyou", "sbs", "cfd",
}

PHISHING_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "password", "wallet", "billing", "invoice", "suspended", "unlock", "auth",
    "webmail", "office365", "microsoft", "paypal", "amazon", "apple", "google",
    "bank", "chase", "netflix", "crypto", "airdrop", "bonus", "gift", "support",
)

KNOWN_BRANDS = (
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "facebook", "instagram", "linkedin", "github", "dropbox", "chase",
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def analyze_domain_ml(raw_domain: str) -> dict[str, Any]:
    """Score a domain (0..100) for DGA randomness, phishing lures, and brand typosquatting."""
    domain = normalize_domain(raw_domain)
    parts = domain.split(".")
    tld = parts[-1]
    sld = parts[-2] if len(parts) >= 2 else parts[0]
    sub_depth = max(0, len(parts) - 2)
    flat = "".join(parts[:-1]) or sld

    entropy = _shannon_entropy(flat)
    digit_ratio = sum(c.isdigit() for c in flat) / max(1, len(flat))
    hyphen_count = flat.count("-")
    vowels = sum(c in "aeiou" for c in flat if c.isalpha())
    letters = sum(c.isalpha() for c in flat)
    consonant_ratio = (letters - vowels) / max(1, letters)

    score = 0.0
    reasons: list[str] = []

    # 1. DGA-style high lexical randomness
    if entropy >= 3.85 and len(flat) >= 10:
        score += 42.0
        reasons.append(f"High domain entropy ({entropy:.2f}) resembles DGA / auto-generated domain")
    elif entropy >= 3.4 and len(flat) >= 12:
        score += 22.0
        reasons.append(f"Elevated lexical entropy ({entropy:.2f})")

    # 2. High digit ratio / consonant clusters
    if digit_ratio >= 0.30 and len(flat) >= 6:
        score += 24.0
        reasons.append(f"Unusual numeric density ({digit_ratio * 100:.0f}% digits)")
    if consonant_ratio >= 0.85 and letters >= 7:
        score += 20.0
        reasons.append("Rare vowel-poor character distribution (possible DGA)")

    # 3. Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        score += 22.0
        reasons.append(f"High-abuse / frequently phished TLD (.{tld})")

    # 4. Phishing / lure keywords
    kw_hits = [kw for kw in PHISHING_KEYWORDS if kw in domain]
    if kw_hits:
        pts = min(38.0, 14.0 * len(kw_hits))
        score += pts
        reasons.append(f"Contains phishing/lure keyword(s): {', '.join(kw_hits[:4])}")

    # 5. Brand typosquatting (edit distance 1-2 from major brand without exact match)
    typos: list[str] = []
    if sld not in KNOWN_BRANDS:
        # Normalize common homoglyphs (0->o, 1->l, 3->e, 5->s)
        norm_sld = sld.translate(str.maketrans("0135", "oles"))
        for brand in KNOWN_BRANDS:
            if abs(len(norm_sld) - len(brand)) <= 2 and (_levenshtein(norm_sld, brand) in {1, 2}):
                typos.append(f"{sld} ≈ {brand}")
    if typos:
        score += 45.0
        reasons.append(f"Possible brand typosquatting detected: {', '.join(typos[:2])}")

    # 6. Excess hyphens or subdomain depth
    if hyphen_count >= 2:
        score += 15.0
        reasons.append(f"Multiple hyphens ({hyphen_count}) common in phishing URLs")
    if sub_depth >= 2:
        score += 15.0
        reasons.append(f"Deep subdomain nesting ({sub_depth} levels)")

    # 7. Long domain length
    if len(domain) >= 35:
        score += 10.0
        reasons.append(f"Unusually long domain ({len(domain)} chars)")

    score = round(min(100.0, score), 2)
    if score >= 75:
        verdict, severity, rec = "CRITICAL", "critical", "BLOCK_RECOMMENDED"
    elif score >= 50:
        verdict, severity, rec = "HIGH_RISK", "high", "BLOCK_RECOMMENDED"
    elif score >= 25:
        verdict, severity, rec = "SUSPICIOUS", "medium", "REVIEW"
    else:
        verdict, severity, rec = "LOW_RISK", "low", "ALLOW_OR_MONITOR"

    if not reasons:
        reasons.append("No DGA, typosquatting, or phishing indicators found")

    return {
        "domain": domain,
        "risk_score": score,
        "verdict": verdict,
        "severity": severity,
        "recommended_action": rec,
        "reasons": reasons,
        "features": {
            "length": len(domain),
            "entropy": round(entropy, 3),
            "digit_ratio": round(digit_ratio, 3),
            "consonant_ratio": round(consonant_ratio, 3),
            "hyphen_count": hyphen_count,
            "subdomain_depth": sub_depth,
            "tld": tld,
        },
    }
