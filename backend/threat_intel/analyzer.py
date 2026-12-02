"""Evidence-based interpretation of threat-intelligence responses."""

from __future__ import annotations

from collections import defaultdict
import ipaddress
from typing import Any, Iterable


def analyze_threat_intel(results: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Convert provider responses into investigation feedback without guessing.

    Only values present in provider responses are used. Missing responses are
    reported as missing data and are never treated as clean or malicious.
    """
    normalized = [result for result in results if isinstance(result, dict)]
    if not normalized:
        return {
            "summary": "No threat-intelligence provider returned data. No reputation-based conclusion was made.",
            "feedback_points": [
                "No provider response is available for the extracted indicators.",
                "Missing threat-intelligence data was not treated as a clean result.",
            ],
            "response_count": 0,
            "provider_count": 0,
            "indicator_count": 0,
            "malicious_response_count": 0,
            "not_flagged_response_count": 0,
            "unknown_response_count": 0,
            "providers": [],
            "confirmed_malicious_ip_addresses": [],
            "malicious_ip_feedback": [],
        }

    feedback_points: list[str] = []
    by_indicator: dict[str, list[dict[str, Any]]] = defaultdict(list)
    providers = sorted({str(result.get("provider") or "Unknown provider") for result in normalized})
    malicious_count = 0
    not_flagged_count = 0
    unknown_count = 0
    confirmed_malicious_ips: dict[str, set[str]] = defaultdict(set)

    for result in normalized:
        provider = str(result.get("provider") or "Unknown provider")
        indicator = str(result.get("indicator") or "unknown indicator")
        by_indicator[indicator].append(result)
        if (
            result.get("malicious") is True
            and _is_public_ip(indicator)
            and not provider.lower().startswith("mock")
        ):
            confirmed_malicious_ips[indicator].add(provider)
        if result.get("malicious") is True:
            malicious_count += 1
        elif result.get("malicious") is False:
            not_flagged_count += 1
        else:
            unknown_count += 1

        raw = result.get("raw") if isinstance(result.get("raw"), dict) else {}
        evidence: list[str] = []

        stats = raw.get("stats")
        if isinstance(stats, dict):
            malicious_engines = _number(stats.get("malicious"))
            total_engines = sum(
                value for value in (_number(item) for item in stats.values()) if value is not None
            )
            if malicious_engines is not None and total_engines:
                evidence.append(
                    f"{provider} recorded {malicious_engines}/{total_engines} malicious engine detections"
                )
            elif malicious_engines is not None:
                evidence.append(f"{provider} recorded {malicious_engines} malicious engine detections")

        if "reputation" in raw and raw.get("reputation") is not None:
            evidence.append(f"{provider} reputation score: {raw['reputation']}")

        if result.get("confidence") is not None:
            evidence.append(f"{provider} confidence score: {result['confidence']}%")

        if "totalReports" in raw and raw.get("totalReports") is not None:
            evidence.append(f"{provider} abuse reports: {raw['totalReports']}")

        if "countryCode" in raw and raw.get("countryCode"):
            evidence.append(f"{provider} country code: {raw['countryCode']}")

        if "pulse_count" in raw and raw.get("pulse_count") is not None:
            evidence.append(f"{provider} pulse count: {raw['pulse_count']}")

        network_signature = raw.get("network_signature")
        if isinstance(network_signature, dict) and network_signature:
            signature_text = "; ".join(
                f"{key.replace('_', ' ')}={value}"
                for key, value in network_signature.items()
            )
            evidence.append(f"{provider} network signature: {signature_text}")

        tags = result.get("tags") or []
        if tags:
            evidence.append(f"{provider} tags: {', '.join(str(tag) for tag in tags)}")

        if result.get("malicious") is True:
            verdict = f"flagged as malicious {indicator}"
        elif result.get("malicious") is False:
            verdict = f"did not flag {indicator} as malicious"
        else:
            verdict = f"returned no malicious/not-malicious verdict for {indicator}"
        if evidence:
            feedback_points.append(
                f"{provider} {verdict}; " + "; ".join(evidence) + "."
            )
        else:
            feedback_points.append(f"{provider} {verdict}.")

    for indicator, indicator_results in sorted(by_indicator.items()):
        indicator_providers = sorted({str(item.get("provider") or "Unknown provider") for item in indicator_results})
        flagged_by = sorted({str(item.get("provider") or "Unknown provider") for item in indicator_results if item.get("malicious") is True})
        has_unknown = any(item.get("malicious") is None for item in indicator_results)
        if flagged_by:
            feedback_points.append(
                f"Cross-provider feedback for {indicator}: {len(flagged_by)} of "
                f"{len(indicator_providers)} responding provider(s) flagged it as malicious "
                f"({', '.join(flagged_by)})."
            )
        elif has_unknown:
            feedback_points.append(
                f"Cross-provider feedback for {indicator}: no responding provider returned a malicious flag, "
                "but at least one response did not provide a verdict; this is not proof that the indicator is safe."
            )
        else:
            feedback_points.append(
                f"Cross-provider feedback for {indicator}: no responding provider flagged it as malicious; "
                "this is not proof that the indicator is safe."
            )

    confirmed_ip_values = sorted(confirmed_malicious_ips)
    malicious_ip_feedback = [
        f"Provider-confirmed malicious public IP: {indicator} (flagged by {', '.join(sorted(providers_for_ip))})."
        for indicator, providers_for_ip in sorted(confirmed_malicious_ips.items())
    ]
    if confirmed_ip_values:
        malicious_ip_summary = (
            " Provider-confirmed malicious public IP address(es): "
            + ", ".join(confirmed_ip_values)
            + "."
        )
    else:
        malicious_ip_summary = (
            " No public IP address received a malicious verdict from the configured provider responses; "
            "no IP address was invented or treated as malicious."
        )
    summary = (
        f"Threat intelligence returned {len(normalized)} response(s) from {len(providers)} provider(s) "
        f"covering {len(by_indicator)} indicator(s). {malicious_count} response(s) flagged malicious and "
        f"{not_flagged_count} explicitly did not flag the indicator; {unknown_count} response(s) did not provide a "
        f"verdict. Missing provider responses were not treated as clean.{malicious_ip_summary}"
    )
    return {
        "summary": summary,
        "feedback_points": feedback_points + malicious_ip_feedback,
        "response_count": len(normalized),
        "provider_count": len(providers),
        "indicator_count": len(by_indicator),
        "malicious_response_count": malicious_count,
        "not_flagged_response_count": not_flagged_count,
        "unknown_response_count": unknown_count,
        "providers": providers,
        "confirmed_malicious_ip_addresses": confirmed_ip_values,
        "malicious_ip_feedback": malicious_ip_feedback,
    }


def _number(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False
