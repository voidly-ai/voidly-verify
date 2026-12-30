"""Free, cite-able country risk report assembled from live public Voidly Atlas data.

Everything in the returned payload is a direct projection of public observatory
feeds (``/v1/censorship-index``, ``/v1/atlas/dpi-fingerprints``,
``/v1/atlas/evasion/<CC>``, ``/v1/measurement/network-depth``) plus the URLs and
timestamps needed to cite it. No paid data, no scoring model of our own beyond
reporting the Voidly Global Censorship Index level as-is.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Mapping

RISK_SCHEMA = "voidly-country-risk/v1"

HONEST_NOTES = [
    "This report is FREE and UNSIGNED: it is raw live Atlas data you can cite, with the API URLs and timestamps below.",
    "risk_band is the Voidly Global Censorship Index level for the rolling 7-day OONI baseline — a measurement summary of observed blocking, not a prediction about your ISP or your traffic.",
    "Zero measurements ('unmeasured') is NOT equivalent to 'free'.",
    "DPI priors reflect publicly documented deployments and are not proof of active blocking on every ISP.",
    "Circumvention success rates are synthetic probe results; they do not prove a tool works for a real human user, and domain-fronting tools are systematically under-estimated.",
]


def _now_utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tool_view(tool: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "tool": tool.get("tool_name") or tool.get("tool_slug"),
        "slug": tool.get("tool_slug"),
        "verdict": tool.get("verdict"),
        "success_rate": tool.get("success_rate"),
        "block_rate": tool.get("block_rate"),
        "confidence_band": tool.get("confidence_band"),
        "sources": tool.get("sources") or [],
        "last_observed": tool.get("last_observed"),
    }


def build_country_risk_report(
    country_code: str,
    *,
    censorship_index: Mapping[str, Any],
    dpi_catalog: Mapping[str, Any] | None = None,
    evasion_country: Mapping[str, Any] | None = None,
    network_depth: Mapping[str, Any] | None = None,
    country_source: str = "--country",
    base_url: str = "https://api.voidly.ai",
    captured_at_utc: str | None = None,
) -> dict[str, Any]:
    """Project live public Atlas feeds into a cite-able per-country risk report."""
    cc = country_code.strip().upper()
    countries = censorship_index.get("countries") or []
    entry = next((c for c in countries if str(c.get("code", "")).upper() == cc), None)

    depth_entry = next(
        (
            c
            for c in ((network_depth or {}).get("countries") or [])
            if str(c.get("country_code", "")).upper() == cc
        ),
        None,
    )
    dpi_priors = [
        {
            "vendor": fp.get("vendor"),
            "vendor_slug": fp.get("vendor_slug"),
            "category": fp.get("category"),
            "confidence_floor": fp.get("confidence_floor"),
            "public_source": fp.get("public_source"),
        }
        for fp in ((dpi_catalog or {}).get("fingerprints") or [])
        if cc in [str(x).upper() for x in (fp.get("country_prior") or [])]
    ]

    ev = evasion_country or {}
    tools = [_tool_view(t) for t in (ev.get("tools") or [])]
    blocked_tools = [t for t in tools if t.get("verdict") in ("blocked", "mostly-blocked")]

    blocked = list((entry or {}).get("blocked") or [])
    samples = int((entry or {}).get("samples") or 0)
    level = (entry or {}).get("level")
    if entry is None:
        risk_band = "unknown"
    elif level == "unmeasured" or samples == 0:
        risk_band = "unmeasured"
    else:
        risk_band = str(level)

    signals = {
        "blocked_categories": len(blocked),
        "dpi_priors_documented": len(dpi_priors),
        "distinct_probe_networks": (depth_entry or {}).get("distinct_networks", 0),
        "circumvention_tools_measured": len(tools),
        "circumvention_tools_blocked_or_mostly_blocked": len(blocked_tools),
    }

    captured = captured_at_utc or _now_utc()
    return {
        "schema": RISK_SCHEMA,
        "country_code": cc,
        "country": (entry or {}).get("country"),
        "country_source": country_source,
        "captured_at_utc": captured,
        "risk_band": risk_band,
        "censorship": {
            "rank": (entry or {}).get("rank"),
            "score": (entry or {}).get("score"),
            "level": level,
            "trend": (entry or {}).get("trend"),
            "samples": samples,
            "blocked": blocked,
            "shrunk_rate": (entry or {}).get("shrunkRate"),
            "low_confidence": (entry or {}).get("lowConfidence"),
            "ingestion_as_of": (entry or {}).get("ingestionAsOf"),
            "measured": entry is not None,
        },
        "dpi_priors": dpi_priors,
        "network_depth": depth_entry,
        "evasion": {
            "n_tools_measured": len(tools),
            "tools": tools,
            "summary": ev.get("summary"),
            "generated_at": ev.get("generated_at"),
            "note": ev.get("note"),
        },
        "signals": signals,
        "citation": {
            "api_urls": {
                "censorship_index": f"{base_url.rstrip('/')}/v1/censorship-index",
                "dpi_fingerprints": f"{base_url.rstrip('/')}/v1/atlas/dpi-fingerprints",
                "evasion_country": f"{base_url.rstrip('/')}/v1/atlas/evasion/{cc}",
                "network_depth": f"{base_url.rstrip('/')}/v1/measurement/network-depth",
            },
            "dataset_version": censorship_index.get("dataset_version"),
            "index_generated_at_utc": censorship_index.get("generated_at_utc"),
            "data_age_hours": censorship_index.get("dataAgeHours"),
            "data_stale": censorship_index.get("dataStale"),
            "signed_proof_included": False,
            "signed_proof_note": (
                "This output is unsigned live data. The Ed25519-signed Atlas snapshot is the paid, "
                "hash-anchored record; the free snapshot + verifier are on the atlas-snapshot-2026-12-30 release."
            ),
        },
        "honest_notes": list(HONEST_NOTES),
    }
