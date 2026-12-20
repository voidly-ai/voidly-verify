"""Cryptographic webhook verification and tamper-evident snapshot receipts."""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import re
from typing import Any, Mapping

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SNAPSHOT_SCHEMA = "voidly-verify-snapshot/v1"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible value into deterministic canonical UTF-8 bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_canonical(obj: Any) -> str:
    """Compute the lowercase 64-hex SHA-256 digest of ``canonical_json_bytes(obj)``."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sign_sentinel_payload(payload_bytes: bytes, secret: str | bytes) -> str:
    """Produce a Voidly Sentinel ``X-Voidly-Signature`` header (``sha256=<hex>``)."""
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not secret_bytes:
        raise ValueError("secret must be non-empty")
    digest = hmac.new(secret_bytes, bytes(payload_bytes), hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_sentinel_signature(
    payload_bytes: bytes,
    signature_header: str,
    secret: str | bytes,
) -> dict[str, Any]:
    """Verify Voidly Sentinel webhook ``X-Voidly-Signature: sha256=<hex>`` in constant time.

    Matches ``alert_signature_scheme`` in ``https://api.voidly.ai/.well-known/sentinel-manifest.json``:
    ``HMAC-SHA256 over POST body with subscriber's hmac_secret. Header X-Voidly-Signature: sha256=<hex>.``
    """
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not secret_bytes:
        return {"valid": False, "reason": "empty_secret"}

    if not isinstance(signature_header, str) or not signature_header.strip():
        return {"valid": False, "reason": "missing_signature_header"}

    header = signature_header.strip()
    if not header.lower().startswith("sha256="):
        return {"valid": False, "reason": "invalid_prefix_expected_sha256"}

    provided_hex = header.split("=", 1)[1].strip().lower()
    if not _HEX64_RE.match(provided_hex):
        return {"valid": False, "reason": "invalid_hex_digest_length_or_chars"}

    expected_hex = hmac.new(secret_bytes, bytes(payload_bytes), hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(expected_hex, provided_hex)
    return {
        "valid": is_valid,
        "reason": "ok" if is_valid else "signature_mismatch",
        "payload_sha256": hashlib.sha256(bytes(payload_bytes)).hexdigest(),
        "payload_bytes": len(payload_bytes),
    }


def build_snapshot_receipt(
    *,
    base_url: str,
    health: Mapping[str, Any] | None = None,
    vpn_availability: Mapping[str, Any] | None = None,
    censorship_index: Mapping[str, Any] | None = None,
    dpi_fingerprints: Mapping[str, Any] | None = None,
    evasion_leaderboard: Mapping[str, Any] | None = None,
    source_agreement: Mapping[str, Any] | None = None,
    network_depth: Mapping[str, Any] | None = None,
    captured_at_utc: str | None = None,
) -> dict[str, Any]:
    """Bundle live Voidly observatory payloads into a tamper-evident SHA-256 snapshot."""
    ts = captured_at_utc or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sections: dict[str, Any] = {}
    section_hashes: dict[str, str] = {}
    for name, payload in (
        ("health", health),
        ("vpn_availability", vpn_availability),
        ("censorship_index", censorship_index),
        ("dpi_fingerprints", dpi_fingerprints),
        ("evasion_leaderboard", evasion_leaderboard),
        ("source_agreement", source_agreement),
        ("network_depth", network_depth),
    ):
        if payload is not None:
            sections[name] = payload
            section_hashes[name] = sha256_canonical(payload)

    body = {
        "schema": SNAPSHOT_SCHEMA,
        "captured_at_utc": ts,
        "base_url": base_url,
        "section_sha256": section_hashes,
        "sections": sections,
    }
    return {
        **body,
        "receipt_sha256": sha256_canonical(body),
    }


def verify_snapshot_receipt(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Verify internal SHA-256 integrity of a saved ``voidly-verify`` snapshot file."""
    errors: list[str] = []
    if snapshot.get("schema") != SNAPSHOT_SCHEMA:
        errors.append(f"unexpected_schema:{snapshot.get('schema')!r}")

    claimed_receipt = snapshot.get("receipt_sha256")
    if not isinstance(claimed_receipt, str) or not _HEX64_RE.match(claimed_receipt):
        errors.append("missing_or_malformed_receipt_sha256")

    sections = snapshot.get("sections")
    claimed_sections = snapshot.get("section_sha256")
    if not isinstance(sections, Mapping) or not isinstance(claimed_sections, Mapping):
        errors.append("missing_sections_or_section_sha256")
        return {"valid": False, "errors": errors}

    if set(sections.keys()) != set(claimed_sections.keys()):
        errors.append("section_keys_mismatch")
    else:
        for name, payload in sections.items():
            actual = sha256_canonical(payload)
            if not hmac.compare_digest(actual, str(claimed_sections.get(name, ""))):
                errors.append(f"section_digest_mismatch:{name}")

    body = {k: v for k, v in snapshot.items() if k != "receipt_sha256"}
    recomputed = sha256_canonical(body)
    if isinstance(claimed_receipt, str) and not hmac.compare_digest(recomputed, claimed_receipt):
        errors.append("receipt_sha256_mismatch")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "receipt_sha256": recomputed,
        "captured_at_utc": snapshot.get("captured_at_utc"),
        "sections": sorted(sections.keys()),
    }


def diff_snapshots(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    min_score_delta: int = 1,
) -> dict[str, Any]:
    """Verify two saved snapshots and compute censorship, DPI, and VPN state diffs."""
    v_before = verify_snapshot_receipt(before)
    v_after = verify_snapshot_receipt(after)
    if not v_before["valid"]:
        raise ValueError(f"before snapshot failed integrity check: {v_before['errors']}")
    if not v_after["valid"]:
        raise ValueError(f"after snapshot failed integrity check: {v_after['errors']}")

    sec_a = before.get("sections", {})
    sec_b = after.get("sections", {})

    # 1. Censorship index diffs
    country_changes: list[dict[str, Any]] = []
    ci_a = {
        str(c.get("code", "")).upper(): c
        for c in (sec_a.get("censorship_index", {}).get("countries") or [])
        if c.get("code")
    }
    ci_b = {
        str(c.get("code", "")).upper(): c
        for c in (sec_b.get("censorship_index", {}).get("countries") or [])
        if c.get("code")
    }
    for code in sorted(set(ci_a) | set(ci_b)):
        row_a = ci_a.get(code)
        row_b = ci_b.get(code)
        if row_a is None:
            country_changes.append({"code": code, "change": "added", "after_score": row_b.get("score")})
            continue
        if row_b is None:
            country_changes.append({"code": code, "change": "removed", "before_score": row_a.get("score")})
            continue
        score_a = row_a.get("score")
        score_b = row_b.get("score")
        score_delta = (score_b - score_a) if isinstance(score_a, (int, float)) and isinstance(score_b, (int, float)) else 0
        blocked_a = set(row_a.get("blocked") or [])
        blocked_b = set(row_b.get("blocked") or [])
        newly_blocked = sorted(blocked_b - blocked_a)
        unblocked = sorted(blocked_a - blocked_b)
        level_changed = row_a.get("level") != row_b.get("level")
        if abs(score_delta) >= min_score_delta or newly_blocked or unblocked or level_changed:
            country_changes.append(
                {
                    "code": code,
                    "country": row_b.get("country") or row_a.get("country"),
                    "score_before": score_a,
                    "score_after": score_b,
                    "score_delta": score_delta,
                    "level_before": row_a.get("level"),
                    "level_after": row_b.get("level"),
                    "newly_blocked": newly_blocked,
                    "unblocked": unblocked,
                }
            )
    country_changes.sort(key=lambda r: abs(r.get("score_delta", 0)), reverse=True)

    # 2. DPI fingerprint catalog diffs
    dpi_a = {fp.get("vendor_slug") for fp in (sec_a.get("dpi_fingerprints", {}).get("fingerprints") or []) if fp.get("vendor_slug")}
    dpi_b = {fp.get("vendor_slug") for fp in (sec_b.get("dpi_fingerprints", {}).get("fingerprints") or []) if fp.get("vendor_slug")}

    # 3. VPN region diffs
    vpn_a = {r.get("id"): r.get("status") for r in (sec_a.get("vpn_availability", {}).get("regions") or []) if r.get("id")}
    vpn_b = {r.get("id"): r.get("status") for r in (sec_b.get("vpn_availability", {}).get("regions") or []) if r.get("id")}
    vpn_changes: list[dict[str, Any]] = []
    for rid in sorted(set(vpn_a) | set(vpn_b)):
        if vpn_a.get(rid) != vpn_b.get(rid):
            vpn_changes.append({"region_id": rid, "before": vpn_a.get(rid), "after": vpn_b.get(rid)})

    return {
        "before": {
            "captured_at_utc": before.get("captured_at_utc"),
            "receipt_sha256": v_before["receipt_sha256"],
        },
        "after": {
            "captured_at_utc": after.get("captured_at_utc"),
            "receipt_sha256": v_after["receipt_sha256"],
        },
        "censorship_changes": country_changes,
        "dpi_catalog_changes": {
            "added": sorted(dpi_b - dpi_a),
            "removed": sorted(dpi_a - dpi_b),
        },
        "vpn_region_changes": vpn_changes,
    }
