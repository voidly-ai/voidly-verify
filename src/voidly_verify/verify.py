"""Schema, freshness, and invariant verifiers for public Voidly observatory payloads."""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class CheckResult:
    """Structured result for one verification check."""

    name: str
    ok: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "summary": self.summary,
            "details": self.details,
            "warnings": self.warnings,
        }


def parse_iso8601_utc(ts: str) -> _dt.datetime:
    """Parse an ISO-8601 UTC timestamp (supporting trailing ``Z``)."""
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    parsed = _dt.datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.astimezone(_dt.timezone.utc)


def verify_health(payload: Mapping[str, Any]) -> CheckResult:
    status = payload.get("status")
    services = payload.get("services") or {}
    worker = payload.get("worker") or {}
    unhealthy = [
        name
        for name, info in services.items()
        if not isinstance(info, Mapping) or info.get("status") != "healthy"
    ]
    ok = status == "healthy" and not unhealthy
    return CheckResult(
        name="health",
        ok=ok,
        summary=(
            f"Worker {worker.get('version', '?')} healthy ({len(services)} upstream services ok)"
            if ok
            else f"Worker status={status!r}, degraded services={unhealthy}"
        ),
        details={
            "status": status,
            "worker_version": worker.get("version"),
            "worker_version_id": worker.get("version_id"),
            "services": dict(services),
            "timestamp": payload.get("timestamp"),
        },
    )


VPN_OK_STATUSES = ("available", "degraded")


def verify_vpn_availability(
    payload: Mapping[str, Any],
    *,
    now_utc: _dt.datetime | None = None,
    max_clock_skew_seconds: float = 300.0,
    strict: bool = False,
) -> CheckResult:
    schema = payload.get("schema")
    status = payload.get("status")
    regions = payload.get("regions") or []
    fresh_ttl = payload.get("fresh_for_seconds")
    observed_raw = payload.get("observed_at")

    warnings: list[str] = []
    age_seconds: float | None = None
    freshness_ok = True

    if isinstance(observed_raw, str):
        try:
            obs = parse_iso8601_utc(observed_raw)
            now = now_utc or _dt.datetime.now(_dt.timezone.utc)
            age_seconds = (now - obs).total_seconds()
            if isinstance(fresh_ttl, (int, float)) and fresh_ttl > 0:
                if age_seconds > float(fresh_ttl) + float(max_clock_skew_seconds):
                    freshness_ok = False
                    warnings.append(
                        f"observed_at age {age_seconds:.1f}s exceeds fresh_for_seconds ({fresh_ttl}s) + skew"
                    )
                elif age_seconds > float(fresh_ttl):
                    warnings.append(
                        f"observed_at age {age_seconds:.1f}s slightly exceeds fresh_for_seconds ({fresh_ttl}s)"
                    )
        except ValueError:
            freshness_ok = False
            warnings.append(f"unparseable observed_at timestamp: {observed_raw!r}")
    else:
        freshness_ok = False
        warnings.append("missing observed_at timestamp")

    available = [r for r in regions if isinstance(r, Mapping) and r.get("status") == "available"]
    unavailable = [r for r in regions if not isinstance(r, Mapping) or r.get("status") != "available"]
    unavailable_ids = [
        (r.get("id") if isinstance(r, Mapping) else None) or "unknown" for r in unavailable
    ]

    # The live fleet endpoint is node-control-health: a single node restart legitimately
    # reports `status: degraded` with N-1/M regions still serving. Treat that as healthy
    # with warnings by default; `strict=True` restores the all-regions-available gate.
    for rid in unavailable_ids:
        warnings.append(f"region not available: {rid}")
    if unavailable and not strict:
        warnings.append(
            f"{len(unavailable)}/{len(regions)} regions not available (degraded fleet; pass --strict to fail on this)"
        )

    status_ok = status in VPN_OK_STATUSES
    all_regions_ok = len(unavailable) == 0
    ok = (
        schema == "voidly-vpn-availability/v1"
        and status_ok
        and len(available) > 0
        and freshness_ok
        and (all_regions_ok or not strict)
    )
    return CheckResult(
        name="vpn_availability",
        ok=ok,
        summary=(
            f"{len(available)}/{len(regions)} regions available "
            f"(scope={payload.get('scope')}, status={status}"
            f"{', strict' if strict else ''})"
        ),
        details={
            "schema": schema,
            "status": status,
            "scope": payload.get("scope"),
            "observed_at": observed_raw,
            "fresh_for_seconds": fresh_ttl,
            "age_seconds": round(age_seconds, 2) if age_seconds is not None else None,
            "available_regions": len(available),
            "total_regions": len(regions),
            "unavailable_regions": unavailable_ids,
            "strict": strict,
            "regions": list(regions),
        },
        warnings=warnings,
    )


def verify_censorship_index(payload: Mapping[str, Any]) -> CheckResult:
    countries = payload.get("countries")
    summary = payload.get("summary") or {}
    metadata = payload.get("metadata") or {}
    warnings: list[str] = []

    if not isinstance(countries, list) or not countries:
        return CheckResult(
            name="censorship_index",
            ok=False,
            summary="Missing or empty countries list in /v1/censorship-index",
        )

    partition_keys = (
        "severeCount",
        "highCount",
        "mediumCount",
        "lowCount",
        "freeCount",
        "unmeasuredCount",
    )
    partition_sum = sum(int(summary.get(k, 0)) for k in partition_keys)
    declared_total = int(metadata.get("totalCountries", len(countries)))
    partition_ok = partition_sum == len(countries) == declared_total
    if not partition_ok:
        warnings.append(
            f"partition_sum={partition_sum}, len(countries)={len(countries)}, declared_total={declared_total}"
        )

    stale = bool(payload.get("dataStale", False))
    if stale:
        warnings.append(f"dataset flagged stale (dataAgeHours={payload.get('dataAgeHours')})")

    ok = partition_ok and not stale
    return CheckResult(
        name="censorship_index",
        ok=ok,
        summary=(
            f"{len(countries)} countries, {metadata.get('totalSamples', 0):,} 7d samples, "
            f"dataAgeHours={payload.get('dataAgeHours')} (version {payload.get('dataset_version')})"
        ),
        details={
            "dataset_version": payload.get("dataset_version"),
            "dataAsOf": payload.get("dataAsOf"),
            "dataAgeHours": payload.get("dataAgeHours"),
            "dataStale": stale,
            "total_countries": len(countries),
            "total_samples": metadata.get("totalSamples"),
            "scoring_version": (payload.get("scoring") or {}).get("scoringVersion"),
            "summary": {k: summary.get(k) for k in partition_keys},
        },
        warnings=warnings,
    )


def verify_dpi_catalog(payload: Mapping[str, Any]) -> CheckResult:
    schema = payload.get("schema")
    fps = payload.get("fingerprints")
    declared = payload.get("n_fingerprints")
    warnings: list[str] = []

    if not isinstance(fps, list) or not fps:
        return CheckResult(
            name="dpi_fingerprints",
            ok=False,
            summary="Missing or empty fingerprints list",
        )

    bad_regex: list[str] = []
    for fp in fps:
        pat = fp.get("upstream_claim_regex")
        if isinstance(pat, str) and pat:
            try:
                re.compile(pat)
            except re.error:
                bad_regex.append(str(fp.get("vendor_slug", "?")))
    if bad_regex:
        warnings.append(f"invalid_regex_in_rules:{bad_regex}")

    count_ok = declared == len(fps)
    if not count_ok:
        warnings.append(f"n_fingerprints={declared} != len(fingerprints)={len(fps)}")

    ok = schema == "voidly-dpi-fingerprints/v1" and count_ok and not bad_regex
    return CheckResult(
        name="dpi_fingerprints",
        ok=ok,
        summary=f"{len(fps)} DPI vendor rules verified ({', '.join(payload.get('vendor_categories') or [])})",
        details={
            "schema": schema,
            "version": payload.get("version"),
            "n_fingerprints": len(fps),
            "vendor_categories": payload.get("vendor_categories"),
            "generated_at": payload.get("generated_at"),
        },
        warnings=warnings,
    )


def verify_evasion_leaderboard(payload: Mapping[str, Any]) -> CheckResult:
    schema = payload.get("schema")
    rows = payload.get("leaderboard")
    declared = payload.get("n_countries")
    warnings: list[str] = []
    if not isinstance(rows, list) or not rows:
        return CheckResult(
            name="evasion_leaderboard",
            ok=False,
            summary="Missing or empty evasion leaderboard",
        )
    if declared is not None and declared != len(rows):
        warnings.append(f"n_countries={declared} != len(leaderboard)={len(rows)}")

    ok = schema == "voidly-evasion-leaderboard/v1" and (declared is None or declared == len(rows))
    return CheckResult(
        name="evasion_leaderboard",
        ok=ok,
        summary=f"{len(rows)} countries measured over {payload.get('lookback_days')}d lookback",
        details={
            "schema": schema,
            "n_countries": len(rows),
            "lookback_days": payload.get("lookback_days"),
            "generated_at": payload.get("generated_at"),
            "honest_caveats": payload.get("honest_caveats") or [],
        },
        warnings=warnings,
    )


def verify_sentinel_manifest(payload: Mapping[str, Any]) -> CheckResult:
    schema = payload.get("alert_payload_schema")
    sig_scheme = payload.get("alert_signature_scheme", "")
    endpoints = payload.get("endpoints")
    ok = (
        isinstance(schema, str)
        and bool(schema)
        and "HMAC-SHA256" in str(sig_scheme)
        and isinstance(endpoints, list)
        and len(endpoints) > 0
    )
    return CheckResult(
        name="sentinel_manifest",
        ok=ok,
        summary=f"Manifest ready ({len(endpoints) if isinstance(endpoints, list) else 0} endpoints, {schema})",
        details={
            "alert_payload_schema": schema,
            "alert_signature_scheme": sig_scheme,
            "designed_for_ai_agents": payload.get("designed_for_ai_agents"),
            "endpoint_count": len(endpoints) if isinstance(endpoints, list) else 0,
        },
    )


def verify_source_agreement(payload: Mapping[str, Any]) -> CheckResult:
    schema = payload.get("schema")
    sources = payload.get("sources") or []
    marginals = payload.get("per_source_marginals") or {}
    vp = marginals.get("voidly_probes") or {}
    vp_days = int(vp.get("n_present", 0))
    corrob = payload.get("confirmed_corroboration_rate")
    ok = (
        schema == "voidly-cross-source-agreement/v1"
        and bool(payload.get("ok", True))
        and "voidly_probes" in sources
        and vp_days > 0
    )
    corrob_pct = f"{float(corrob) * 100:.1f}%" if isinstance(corrob, (int, float)) else "n/a"
    return CheckResult(
        name="source_agreement",
        ok=ok,
        summary=(
            f"{len(sources)} sources ({', '.join(sources)}): "
            f"voidly_probes={vp_days:,} country-days, {corrob_pct} multi-source corroboration"
        ),
        details={
            "schema": schema,
            "sources": list(sources),
            "window_days": payload.get("window_days"),
            "n_country_days_total": payload.get("n_country_days_total"),
            "n_country_days_with_2plus_sources": payload.get("n_country_days_with_2plus_sources"),
            "confirmed_corroboration_rate": corrob,
            "per_source_marginals": dict(marginals),
            "pairwise_kappa": payload.get("pairwise_kappa") or {},
            "honest_caveats": payload.get("honest_caveats") or [],
        },
    )


def verify_network_depth(payload: Mapping[str, Any]) -> CheckResult:
    countries = payload.get("countries")
    if not isinstance(countries, list) or not countries:
        return CheckResult(
            name="network_depth",
            ok=False,
            summary="Missing or empty countries list in /v1/measurement/network-depth",
        )
    total_nets = sum(int(c.get("distinct_networks", 0)) for c in countries)
    total_rows = sum(int(c.get("evidence_rows", 0)) for c in countries)
    deep_count = sum(1 for c in countries if c.get("depth_band") == "deep")
    ok = total_nets > 0 and total_rows > 0
    return CheckResult(
        name="network_depth",
        ok=ok,
        summary=f"{total_nets:,} distinct ISP/ASN networks across {len(countries)} countries ({deep_count} deep, {total_rows:,} evidence rows)",
        details={
            "country_count": len(countries),
            "deep_countries": deep_count,
            "total_distinct_networks": total_nets,
            "total_evidence_rows": total_rows,
            "bands": payload.get("bands") or {},
        },
    )


def lookup_country_dossier(
    country_code: str,
    *,
    censorship_index: Mapping[str, Any],
    dpi_catalog: Mapping[str, Any],
    evasion_country: Mapping[str, Any] | None = None,
    network_depth: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble a verified country dossier from public Voidly observatory feeds."""
    cc = country_code.strip().upper()
    countries = censorship_index.get("countries") or []
    entry = next(
        (c for c in countries if str(c.get("code", "")).upper() == cc),
        None,
    )
    depth_entry = next(
        (c for c in ((network_depth or {}).get("countries") or []) if str(c.get("country_code", "")).upper() == cc),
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
        for fp in (dpi_catalog.get("fingerprints") or [])
        if cc in [str(x).upper() for x in (fp.get("country_prior") or [])]
    ]

    return {
        "country_code": cc,
        "dataset_version": censorship_index.get("dataset_version"),
        "censorship_index": entry,
        "network_depth": depth_entry,
        "dpi_priors": dpi_priors,
        "evasion": evasion_country,
        "honest_notes": [
            "Voidly Observatory combines Voidly's first-party & community probe network (voidly_probes) with OONI, CensoredPlanet, and IODA; /v1/censorship-index uses the rolling 7-day OONI baseline.",
            "Per-country ingestionAsOf is the ingestion stamp, not a real-time measurement clock.",
            "Zero measurements ('unmeasured') is NOT equivalent to 'free'.",
            "DPI priors reflect publicly documented deployments and are not proof of active blocking on every ISP.",
        ],
    }
