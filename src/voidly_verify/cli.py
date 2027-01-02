"""Command-line interface for voidly-verify."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .client import DEFAULT_BASE_URL, VoidlyClient, VoidlyClientError
from .crypto import (
    build_snapshot_receipt,
    diff_snapshots,
    verify_sentinel_signature,
    verify_snapshot_receipt,
)
from .dpi import score_dpi_observation
from .pq_tls import DEFAULT_HOSTS, clean_hosts, scan_hosts, valid_hostname
from .risk import build_country_risk_report
from .verify import (
    CheckResult,
    lookup_country_dossier,
    verify_censorship_index,
    verify_dpi_catalog,
    verify_evasion_leaderboard,
    verify_health,
    verify_network_depth,
    verify_sentinel_manifest,
    verify_source_agreement,
    verify_vpn_availability,
)

VOIDLY_VPN_UTM = "https://voidly.ai/pricing?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify#vpn"
CTA_OPT_OUT_ENV = "VOIDLY_VERIFY_NO_CTA"
PRO_CTA_LINE = (
    "Voidly Secure VPN — post-quantum desktop client, 2-hop routing, cancel anytime: "
    f"{VOIDLY_VPN_UTM}"
)
PQ_FIX_SAMPLE_UTM = (
    "https://voidly.ai/pq-fix/sample"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical"
)
PQ_FIX_RECEIPT_UTM = (
    "https://voidly.ai/pq-fix"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical"
)
PQ_AUDIT_UTM = (
    "https://voidly.ai/pq-audit"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical"
)
PQ_PATCH_UTM = (
    "https://voidly.ai/pq-patch"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical"
)
PQ_PROOF_MONTH_UTM = (
    "https://voidly.ai/pq-pro"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_proofmonth"
)
# Direct one-click Stripe Payment Link for the $1 Proof Month (same SKU as the
# /pq-pro "Start the $1 Proof Month" button). Removes the landing-page hop so
# the FAIL moment converts in a single click with no form and no reply needed.
PQ_PROOF_MONTH_1CLICK_UTM = (
    "https://buy.stripe.com/14A9AS3Ghh2Q5NUg67gfu0B"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_proofmonth_1click"
)
PQ_TICKET_UTM = (
    "https://voidly.ai/pq-audit"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_ticket"
)
PQ_RECEIPT_UTM = (
    "https://voidly.ai/pq-receipt"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_receipt"
)
PQ_SHIELD_UTM = (
    "https://voidly.ai/pq-fix"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=shield29#shield"
)
PQ_RENEWAL_WATCH_UTM = (
    "https://buy.stripe.com/cNifZg1y927W5NU6vxgfu0H"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=renewal_watch_19"
)
ATLAS_FREE_RELEASE_UTM = (
    "https://github.com/voidly-ai/voidly-verify/releases/tag/atlas-snapshot-2026-12-30"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=atlas_check_risk"
)
ATLAS_RENEWAL_WATCH_UTM = PQ_RENEWAL_WATCH_UTM
ATLAS_PROOF_HINT = (
    "  The report above is free and unsigned — cite the API URLs + timestamps as-is.\n"
    f"  Free Ed25519-signed snapshot of 2026-12-30 + offline verifier (run it yourself, no email): {ATLAS_FREE_RELEASE_UTM}\n"
    "  Need a newer date? Write to support@voidly.ai for a quote.\n"
    f"  Watch one hostname instead: monthly re-scan + email the day it flips to hybrid PQ ($19/yr, cancel anytime): {ATLAS_RENEWAL_WATCH_UTM}"
)
# Lean 4-line FAIL footer: 8 competing links caused choice overload. One free
# CTA, one paid one-click CTA (direct Stripe Payment Link for the $1 Proof
# Month), and one link to the free patch recipe + the rest of the ladder.
PQ_CLASSICAL_HINT = (
    "  One or more hosts above still answer classical-only X25519 (no ML-KEM hybrid KEX).\n"
    f"  Free instant self-serve audit for any host, no email: {PQ_AUDIT_UTM}\n"
    f"  Own endpoint still classical-only? $1/month Voidly VPN Pro — one click, no form, no promo code (one device, cancel anytime in the Stripe billing portal, 14-day full refund on your first payment): {PQ_PROOF_MONTH_1CLICK_UTM}\n"
    f"  Free 7-command patch recipe, worked example, and the full ladder ($9 receipt, $19/yr watch, $29 Shield Pass, $99 record): {PQ_PROOF_MONTH_UTM}"
)


# Skeptic mode: the skeptic does not have to trust a single fetch. Each of the
# three public feeds is fetched twice, byte-hashed, and the sampled claims must
# come back identical both times — and the same hash is reproducible by hand.
PROOF1_SKEPTIC_UTM = (
    "https://voidly.ai/pricing?utm_source=voidly-verify-cli&utm_medium=cli"
    "&utm_campaign=proof1_skeptic#vpn"
)
SKEPTIC_FEEDS = (
    ("censorship_index", "/v1/censorship-index"),
    ("dpi_fingerprints", "/v1/atlas/dpi-fingerprints"),
    ("source_agreement", "/v1/atlas/source-agreement"),
)
SKEPTIC_OFFER_HINT = (
    "  Skeptical of a VPN vendor's own numbers? Good — that is the point.\n"
    "  Run the check first. If the receipts hold up, $1/month Voidly VPN Pro is one\n"
    "  click, no promo code to type: " + PQ_PROOF_MONTH_1CLICK_UTM + "\n"
    "  One device, cancel anytime in the Stripe billing portal, 14-day full refund on your first payment.\n"
    f"  Prefer to read the terms first: {PROOF1_SKEPTIC_UTM}"
)


def _emit_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _stdout_is_interactive() -> bool:
    isatty = getattr(sys.stdout, "isatty", None)
    try:
        return bool(isatty and isatty())
    except ValueError:  # closed stream
        return False


def _cta_allowed() -> bool:
    """True unless the operator opted out via VOIDLY_VERIFY_NO_CTA."""
    return os.environ.get(CTA_OPT_OUT_ENV, "").strip() in ("", "0")


def _print_pro_cta() -> None:
    """Print one quiet footer line pointing to Voidly plans.

    Human terminals only: skipped for --json output, whenever stdout is
    redirected (pipes, CI logs, cron mail), and when VOIDLY_VERIFY_NO_CTA is set.
    """
    if not _cta_allowed():
        return
    if not _stdout_is_interactive():
        return
    print("")
    print(PRO_CTA_LINE)


# PASS-moment CTA: the scan just proved the fix worked. Sell the *proof* (signed,
# dated artifact for a compliance file), not the VPN — the buyer here is the
# engineer who just closed the ticket and now has to show an auditor it stays closed.
PQ_SHIELD_1CLICK_UTM = (
    "https://buy.stripe.com/9B6cN44Kl3c06RYbPRgfu0r"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=pq_hybrid_proof_shield29"
)
PQ_FIX_RECEIPT_1CLICK_UTM = (
    "https://buy.stripe.com/aFadR80u58wk5NUcTVgfu0l"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=pq_hybrid_proof_receipt99"
)
PQ_HYBRID_PROOF_HINT = (
    "  Every host above negotiated hybrid PQ (ML-KEM) — that block is a dated, reproducible record.\n"
    f"  Signed, dated proof of it for one hostname, 48h, no account ($29): {PQ_SHIELD_1CLICK_UTM}\n"
    f"  Re-measure after a regression, before/after signed receipt ($99): {PQ_FIX_RECEIPT_1CLICK_UTM}"
)


def _print_pq_classical_hint(payload: dict[str, Any]) -> None:
    """Point classical-only scan results at the free specimen and the paid Fix Receipt.

    Unlike the pricing footer this also prints when stdout is redirected, because
    CI logs are where `pq-tls --fail-on-classical` failures actually get read.
    Skipped for --json output and when VOIDLY_VERIFY_NO_CTA is set.
    """
    if not _cta_allowed():
        return
    if not payload.get("pq_hybrid_absent"):
        return
    print("")
    print(PQ_CLASSICAL_HINT)



def _print_pq_hybrid_proof_hint(payload: dict[str, Any]) -> None:
    """PASS-moment CTA: offer the signed, dated proof when every host came back hybrid.

    Prints when stdout is redirected too (CI logs are where a green pq-tls gate is
    read and pasted into a change record). Skipped for --json and VOIDLY_VERIFY_NO_CTA.
    """
    if not _cta_allowed():
        return
    if payload.get("pq_hybrid_absent", 0) > 0:
        return
    if payload.get("pq_hybrid_ok", 0) <= 0:
        return
    print("")
    print(PQ_HYBRID_PROOF_HINT)

def render_pq_ticket_markdown(payload: dict[str, Any]) -> str:
    """Render a paste-ready GitHub issue body for a classical-only pq-tls finding.

    The scan is the free gift; the markdown is the artifact a developer files in
    their own repo. Every filed issue carries a dated, reproducible measurement
    and one link back to the public scorecard.
    """
    results = payload.get("results") or []
    classical = [r for r in results if not r.get("pq_kex")]
    total = payload.get("hosts_total", len(results))
    scanned_at = payload.get("scanned_at", "unknown")
    host_list = ",".join(str(r.get("host")) for r in classical)

    if not classical:
        return "\n".join(
            [
                f"## Post-quantum TLS 1.3 readiness: {total}/{total} hosts negotiate hybrid PQ",
                "",
                f"Measured {scanned_at} with `voidly-verify {__version__}`.",
                "",
                f"Public scorecard, re-measured daily: {PQ_TICKET_UTM}",
            ]
        )

    lines = [
        f"## Post-quantum TLS 1.3 readiness: {len(classical)} of {total} host(s) still classical-only",
        "",
        f"Measured **{scanned_at}** with `voidly-verify {__version__}` — one vantage point, "
        "TLS handshake only (hybrid key exchange; CertificateVerify signatures are still classical).",
        "",
        "| Host | PQ KEX | Negotiated group | Signature |",
        "| --- | --- | --- | --- |",
    ]
    for r in classical:
        lines.append(
            f"| `{r.get('host')}` | NO | `{r.get('group') or '-'}` | `{r.get('sig_alg') or '-'}` |"
        )
    lines += [
        "",
        "**Why it matters:** a classical-only key exchange means traffic recorded today can be "
        "decrypted later, once a cryptographically-relevant quantum computer exists "
        "(harvest-now-decrypt-later). Negotiating `X25519MLKEM768` is a server-side upgrade — "
        "no client change required.",
        "",
        "**Reproduce:**",
        "",
        "```sh",
        "pip install voidly-verify",
        f"voidly-verify pq-tls --hosts {host_list}",
        "```",
        "",
        f"Public scorecard (re-measured daily): {PQ_TICKET_UTM}",
    ]
    if _cta_allowed():
        lines.append(
            f"Want a dated before/after receipt once it ships: {PQ_FIX_RECEIPT_UTM}"
        )
    return "\n".join(lines)


def _cmd_audit(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    checks = []
    for fn, verifier in (
        (client.health, verify_health),
        (client.sentinel_manifest, verify_sentinel_manifest),
        (client.vpn_availability, verify_vpn_availability),
        (client.source_agreement, verify_source_agreement),
        (client.network_depth, verify_network_depth),
        (client.censorship_index, verify_censorship_index),
        (client.dpi_fingerprints, verify_dpi_catalog),
        (client.evasion_leaderboard, verify_evasion_leaderboard),
    ):
        try:
            payload = fn()
            checks.append(verifier(payload))
        except VoidlyClientError as exc:
            checks.append(
                CheckResult(
                    name=fn.__name__,
                    ok=False,
                    summary=str(exc),
                )
            )

    all_ok = all(c.ok for c in checks)
    if args.json:
        _emit_json({"ok": all_ok, "base_url": client.base_url, "checks": [c.to_dict() for c in checks]})
        return 0 if all_ok else 1

    print(f"Voidly Live Observatory Audit ({client.base_url})")
    print("-" * 72)
    for c in checks:
        badge = "PASS" if c.ok else "FAIL"
        print(f"  [{badge}] {c.name:20s} {c.summary}")
        for w in c.warnings:
            print(f"         note: {w}")
    print("-" * 72)
    print(f"Result: {'ALL CHECKS PASSED' if all_ok else 'ONE OR MORE CHECKS FAILED'}")
    _print_pro_cta()
    return 0 if all_ok else 1


def _cmd_atlas_check(args: argparse.Namespace) -> int:
    """Free, cite-able country risk report built from live public Atlas feeds."""
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    explicit = getattr(args, "country", None)
    if explicit:
        cc = explicit.strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            raise ValueError(f"--country must be a 2-letter ISO code, got: {explicit!r}")
        country_source = "--country"
    else:
        cc = client.edge_country()
        country_source = "voidly-edge-trace"

    ci = client.censorship_index()
    try:
        dpi = client.dpi_fingerprints()
    except VoidlyClientError:
        dpi = None
    try:
        nd = client.network_depth()
    except VoidlyClientError:
        nd = None
    try:
        ev = client.evasion_country(cc)
    except VoidlyClientError:
        ev = None

    report = build_country_risk_report(
        cc,
        censorship_index=ci,
        dpi_catalog=dpi,
        evasion_country=ev,
        network_depth=nd,
        country_source=country_source,
        base_url=client.base_url,
    )

    if args.json:
        _emit_json(report)
        return 0 if report["censorship"]["measured"] else 1

    cens = report["censorship"]
    if not cens["measured"]:
        print(f"Country code '{cc}' not found in Voidly Global Censorship Index.", file=sys.stderr)
        return 1

    print(f"Voidly Atlas Country Check: {report['country']} ({cc}) — {report['risk_band'].upper()} risk band")
    print("-" * 72)
    print(f"  Country resolved from: {country_source}")
    print(
        f"  Censorship Index: #{cens['rank']} | score {cens['score']}/100 ({cens['level']}) | "
        f"trend {cens['trend']} | 7d samples {cens['samples']:,}"
    )
    print(
        f"  Observed blocked categories ({len(cens['blocked'])}): "
        f"{', '.join(cens['blocked']) if cens['blocked'] else 'none listed'}"
    )
    print(f"  Per-country ingestionAsOf: {cens['ingestion_as_of']} | low confidence: {cens['low_confidence']}")
    depth = report.get("network_depth")
    if depth:
        print(
            f"  Network depth: {depth.get('distinct_networks')} distinct ISP/ASN networks "
            f"({depth.get('depth_band')} band)"
        )
    priors = report.get("dpi_priors") or []
    print(f"  Documented DPI priors: {len(priors)}")
    for fp in priors[:6]:
        print(f"    - {fp.get('vendor')} [{fp.get('category')}] source: {fp.get('public_source')}")
    ev_view = report.get("evasion") or {}
    tools = ev_view.get("tools") or []
    if tools:
        print(f"  Circumvention tools measured (30d): {len(tools)}")
        for t in tools[:8]:
            sr = t.get("success_rate")
            sr_txt = f"{sr * 100:.1f}%" if isinstance(sr, (int, float)) else "n/a"
            print(f"    - {t.get('slug')}: {t.get('verdict')} (probe success {sr_txt}, confidence {t.get('confidence_band')})")
    else:
        note = ev_view.get("note") or "no evasion probe rows for this country in the last 30 days"
        print(f"  Circumvention tools measured (30d): 0 — {note}")
    print("-" * 72)
    citation = report["citation"]
    print("Cite this free report (raw JSON: add --json):")
    print(f"  index: {citation['api_urls']['censorship_index']}")
    print(f"  evasion: {citation['api_urls']['evasion_country']}")
    print(f"  dpi: {citation['api_urls']['dpi_fingerprints']}")
    print(
        f"  dataset_version: {citation['dataset_version']} | index generated_at_utc: "
        f"{citation['index_generated_at_utc']} | data_age_hours: {citation['data_age_hours']} | "
        f"stale: {citation['data_stale']}"
    )
    print(f"  signed proof included: {citation['signed_proof_included']} — {citation['signed_proof_note']}")
    if _cta_allowed():
        print("")
        print(ATLAS_PROOF_HINT)
    return 0


def _cmd_country(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    cc = args.code.strip().upper()
    ci = client.censorship_index()
    dpi = client.dpi_fingerprints()
    try:
        nd = client.network_depth()
    except VoidlyClientError:
        nd = None
    try:
        ev = client.evasion_country(cc)
    except VoidlyClientError:
        ev = None

    dossier = lookup_country_dossier(
        cc,
        censorship_index=ci,
        dpi_catalog=dpi,
        evasion_country=ev,
        network_depth=nd,
    )
    if args.json:
        _emit_json(dossier)
        return 0 if dossier["censorship_index"] is not None else 1

    entry = dossier["censorship_index"]
    if entry is None:
        print(f"Country code '{cc}' not found in Voidly Global Censorship Index.", file=sys.stderr)
        return 1

    print(f"Country Dossier: {entry.get('country')} ({cc}) — Voidly Index {dossier['dataset_version']}")
    print("-" * 72)
    print(
        f"  Rank: #{entry.get('rank')} | Score: {entry.get('score')}/100 ({entry.get('level')}) | "
        f"Trend: {entry.get('trend')} | 7d Samples: {entry.get('samples', 0):,}"
    )
    print(
        f"  Per-Country ingestionAsOf: {entry.get('ingestionAsOf')} | "
        f"Low Confidence: {entry.get('lowConfidence')}"
    )
    blocked = entry.get("blocked") or []
    print(f"  Observed Blocked Categories: {', '.join(blocked) if blocked else 'none listed'}")
    depth = dossier.get("network_depth")
    if depth:
        print(
            f"  Network Measurement Depth:   {depth.get('distinct_networks')} distinct ISP/ASN networks "
            f"({depth.get('depth_band')}, {depth.get('evidence_rows', 0):,} evidence rows)"
        )

    print("\nDocumented DPI Midbox Priors:")
    if dossier["dpi_priors"]:
        for p in dossier["dpi_priors"]:
            print(f"  - {p['vendor']} ({p['category']}, floor={p['confidence_floor']}) [{p['public_source']}]")
    else:
        print("  - None listed in current public DPI fingerprint catalog.")

    print("\nCircumvention Tool Reachability (30d probe telemetry):")
    tools = (ev or {}).get("tools") or []
    if tools:
        for t in tools:
            rate = float(t.get("success_rate", 0.0)) * 100.0
            print(
                f"  - {t.get('tool_name', t.get('tool_slug')):34s} "
                f"{rate:5.1f}% ({t.get('verdict')}, n={t.get('n_total_probes')}, conf={t.get('confidence')})"
            )
    else:
        print("  - No 30-day evasion probe rows published for this country.")

    print("\nHonest Caveats:")
    for note in dossier["honest_notes"]:
        print(f"  * {note}")
    _print_pro_cta()
    return 0


def _cmd_dpi(args: argparse.Namespace) -> int:
    if args.catalog:
        catalog = json.loads(Path(args.catalog).read_text(encoding="utf-8"))
    else:
        client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
        catalog = client.dpi_fingerprints()

    fingerprints = catalog.get("fingerprints") or []
    has_query = any([args.country, args.signal, args.method, args.text])

    if not has_query:
        if args.json:
            _emit_json(catalog)
            return 0
        print(f"Voidly Public DPI Fingerprint Catalog ({len(fingerprints)} rules, {catalog.get('version')})")
        print("-" * 72)
        for fp in fingerprints:
            priors = ",".join(fp.get("country_prior") or [])
            print(
                f"  {fp.get('vendor_slug'):24s} | {fp.get('vendor'):32s} | "
                f"floor={fp.get('confidence_floor')} | priors={priors}"
            )
        _print_pro_cta()
        return 0

    result = score_dpi_observation(
        fingerprints,
        country=args.country,
        signal_type=args.signal,
        blocking_method=args.method,
        text=args.text,
    )
    if args.json:
        _emit_json(result)
        return 0

    print("Local DPI Fingerprint Match (Voidly Weighted Rubric)")
    print("-" * 72)
    winner = result["winner"]
    if winner:
        print(
            f"  MATCH: {winner['vendor']} ({winner['vendor_slug']}) — "
            f"score {winner['score']:.2f} >= floor {winner['confidence_floor']:.2f}"
        )
        print(f"  Category: {winner['category']}")
        print(f"  Component Hits: {winner['hits']}")
        if winner.get("public_source"):
            print(f"  Source: {winner['public_source']}")
        if winner.get("what_it_is"):
            print(f"  Notes: {winner['what_it_is']}")
    else:
        print("  NO MATCH above confidence_floor.")
    if len(result["candidates"]) > 1:
        print("\nOther non-zero candidates:")
        for c in result["candidates"][1:6]:
            print(
                f"  - {c['vendor']:30s} score={c['score']:.2f} "
                f"(floor={c['confidence_floor']:.2f}, matched={c['matched']})"
            )
    _print_pro_cta()
    return 0


def _cmd_evasion(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    if args.country:
        data = client.evasion_country(args.country)
        if args.json:
            _emit_json(data)
            return 0
        print(f"Circumvention Reachability — {data.get('country_code')} ({data.get('lookback_days')}d lookback)")
        print("-" * 72)
        for t in data.get("tools") or []:
            rate = float(t.get("success_rate", 0.0)) * 100.0
            print(
                f"  {t.get('tool_name', t.get('tool_slug')):34s} "
                f"{rate:5.1f}% | {t.get('verdict'):8s} | probes={t.get('n_total_probes'):5d} | conf={t.get('confidence')}"
            )
        _print_pro_cta()
        return 0

    lb = client.evasion_leaderboard()
    rows = (lb.get("leaderboard") or [])[: args.top]
    if args.json:
        _emit_json({**lb, "leaderboard": rows})
        return 0

    print(f"Voidly Evasion Leaderboard (Top {len(rows)} of {lb.get('n_countries')} countries, {lb.get('lookback_days')}d)")
    print("-" * 72)
    for row in rows:
        best = row.get("best_tool") or {}
        worst = row.get("worst_tool") or {}
        flag = " [LOW-CONF]" if row.get("low_confidence_only") else ""
        print(
            f"  {row.get('country_code'):3s} | best: {best.get('tool_name', '?'):16s} "
            f"{float(best.get('success_rate', 0.0))*100:5.1f}% (n={best.get('n_total_probes', 0):4d}) | "
            f"worst: {worst.get('tool_name', '?'):14s} {float(worst.get('success_rate', 0.0))*100:5.1f}%{flag}"
        )
    _print_pro_cta()
    return 0


def _cmd_sources(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    sa = client.source_agreement()
    nd = client.network_depth()
    res_sa = verify_source_agreement(sa)
    res_nd = verify_network_depth(nd)
    if args.json:
        _emit_json(
            {
                "ok": res_sa.ok and res_nd.ok,
                "source_agreement": res_sa.to_dict(),
                "network_depth": res_nd.to_dict(),
            }
        )
        return 0 if (res_sa.ok and res_nd.ok) else 1

    print(f"Voidly Multi-Source Observatory Corroboration ({sa.get('window_days')}d window)")
    print("-" * 72)
    print(
        f"  Country-days tracked:          {sa.get('n_country_days_total', 0):,} "
        f"(2+ source overlap: {sa.get('n_country_days_with_2plus_sources', 0):,})"
    )
    corrob = float(sa.get("confirmed_corroboration_rate") or 0.0) * 100.0
    print(
        f"  Confirmed corroboration (2+):  {corrob:.1f}% "
        f"({sa.get('n_confirmed_corroborated_by_2plus', 0):,} / {sa.get('n_country_days_with_confirmed_censorship', 0):,})"
    )
    print(f"  Network depth:                 {res_nd.summary}")
    print("\nPer-Source Coverage (Voidly First-Party Probes + Corroborating Feeds):")
    marginals = sa.get("per_source_marginals") or {}
    for src in sa.get("sources") or []:
        info = marginals.get(src) or {}
        label = "voidly_probes (Voidly + Community)" if src == "voidly_probes" else src
        print(
            f"  - {label:36s} {int(info.get('n_present', 0)):6,d} country-days "
            f"({float(info.get('rate', 0.0))*100:5.1f}%)"
        )
    pair = (sa.get("pairwise_kappa") or {}).get("ooni|voidly_probes") or {}
    if pair:
        print(
            f"\n  Unique Voidly Probe Detections: {int(pair.get('n_b_only', 0)):,} country-days "
            f"caught by voidly_probes where OONI did not fire (+{int(pair.get('n_both_present', 0)):,} corroborated)."
        )
    _print_pro_cta()
    return 0 if (res_sa.ok and res_nd.ok) else 1


def _cmd_vpn(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    vpn = client.vpn_availability()
    res = verify_vpn_availability(vpn, strict=bool(getattr(args, "strict", False)))
    if args.json:
        _emit_json(res.to_dict())
        return 0 if res.ok else 1

    print(f"Voidly Secure VPN Live Availability — {res.summary}")
    print(f"Observed: {res.details['observed_at']} (fresh TTL: {res.details['fresh_for_seconds']}s)")
    print("-" * 72)
    for r in res.details["regions"]:
        print(f"  [{r.get('status', '?').upper():9s}] {r.get('id'):15s} {r.get('city')}, {r.get('country')}")
    print("-" * 72)
    for w in res.warnings:
        print(f"  note: {w}")
    print(f"Result: {'OK' if res.ok else 'FAILED'}")
    _print_pro_cta()
    return 0 if res.ok else 1


def _cmd_hmac(args: argparse.Namespace) -> int:
    secret = args.secret if args.secret else os.environ.get(args.secret_env, "")
    if not secret:
        print(
            f"Error: provide a secret via --secret-env {args.secret_env or 'VOIDLY_HMAC_SECRET'} or --secret.",
            file=sys.stderr,
        )
        return 2
    payload_bytes = Path(args.payload).read_bytes()
    result = verify_sentinel_signature(payload_bytes, args.signature, secret)
    if args.json:
        _emit_json(result)
    else:
        status = "VALID" if result["valid"] else f"INVALID ({result['reason']})"
        print(f"Sentinel HMAC-SHA256 Signature: {status}")
        if "payload_sha256" in result:
            print(f"Payload SHA-256 ({result['payload_bytes']} bytes): {result['payload_sha256']}")
    return 0 if result["valid"] else 1


def _cmd_snapshot(args: argparse.Namespace) -> int:
    client = VoidlyClient(base_url=args.base_url, timeout=args.timeout)
    snap = build_snapshot_receipt(
        base_url=client.base_url,
        health=client.health(),
        vpn_availability=client.vpn_availability(),
        censorship_index=client.censorship_index(),
        dpi_fingerprints=client.dpi_fingerprints(),
        evasion_leaderboard=client.evasion_leaderboard(),
        source_agreement=client.source_agreement(),
        network_depth=client.network_depth(),
    )
    out_path = Path(args.output)
    out_path.write_text(json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        _emit_json({"output": str(out_path), "captured_at_utc": snap["captured_at_utc"], "receipt_sha256": snap["receipt_sha256"]})
    else:
        print(f"Saved tamper-evident Voidly snapshot -> {out_path}")
        print(f"Captured UTC:   {snap['captured_at_utc']}")
        print(f"Receipt SHA256: {snap['receipt_sha256']}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).read_text(encoding="utf-8"))
    if args.verify_only:
        v_a = verify_snapshot_receipt(before)
        v_b = verify_snapshot_receipt(after)
        ok = v_a["valid"] and v_b["valid"]
        _emit_json({"ok": ok, "before": v_a, "after": v_b})
        return 0 if ok else 1

    diff = diff_snapshots(before, after, min_score_delta=args.min_score_delta)
    if args.json:
        _emit_json(diff)
        return 0

    print("Voidly Snapshot Diff (both SHA-256 receipts verified)")
    print(f"  Before: {diff['before']['captured_at_utc']} ({diff['before']['receipt_sha256'][:16]}...)")
    print(f"  After:  {diff['after']['captured_at_utc']} ({diff['after']['receipt_sha256'][:16]}...)")
    print("-" * 72)
    print(f"  Censorship shifts: {len(diff['censorship_changes'])}")
    for c in diff["censorship_changes"][:15]:
        print(
            f"    - {c['code']} ({c.get('country', '?')}): "
            f"score {c.get('score_before')} -> {c.get('score_after')} "
            f"(newly_blocked={c.get('newly_blocked', [])}, unblocked={c.get('unblocked', [])})"
        )
    print(f"  DPI catalog changes: +{len(diff['dpi_catalog_changes']['added'])} / -{len(diff['dpi_catalog_changes']['removed'])}")
    print(f"  VPN region changes:  {len(diff['vpn_region_changes'])}")
    return 0


def _cmd_pq_tls(args: argparse.Namespace) -> int:
    """Measure hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) readiness."""
    hosts: list[str] = []
    if args.hosts:
        hosts.extend(h.strip() for h in str(args.hosts).split(","))
    if args.hosts_file:
        for line in Path(args.hosts_file).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                hosts.append(line)
    if not hosts:
        hosts = list(DEFAULT_HOSTS)
    targets = clean_hosts(hosts)
    if not targets:
        raise ValueError("no valid hostnames to probe")

    payload = scan_hosts(targets, workers=args.workers, timeout=args.probe_timeout, openssl=args.openssl)
    if args.output:
        out_path = Path(args.output)
        out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.json:
        _emit_json(payload)
    elif args.markdown:
        print(render_pq_ticket_markdown(payload))
    else:
        print("Voidly Pre-Q-Day PQ TLS Readiness (hybrid KEX: X25519MLKEM768 + X25519)")
        print(f"  scanned_at: {payload['scanned_at']}  hosts: {payload['hosts_total']}  duration: {payload['duration_sec']}s")
        print(f"  hybrid PQ negotiated: {payload['pq_hybrid_ok']}  classical-only: {payload['pq_hybrid_absent']}  probe errors: {payload['probe_errors']}")
        print("-" * 78)
        print(f"  {'HOST':<28} {'PQ KEX':<7} {'GROUP':<20} {'SIG':<26}")
        for r in payload["results"]:
            state = "yes" if r["pq_kex"] else (r["error"] or "no")
            print(f"  {r['host']:<28} {state:<7} {str(r['group'] or '-'):<20} {str(r['sig_alg'] or '-'):<26}")
        print("-" * 78)
        print("  Limit: hybrid KEX only; CertificateVerify signatures and WebPKI chains are still classical.")
        print("  Single vantage point, single point in time.")
        _print_pq_classical_hint(payload)
        _print_pq_hybrid_proof_hint(payload)
        _print_pro_cta()

    if args.fail_on_classical and payload["pq_hybrid_absent"] > 0:
        return 1
    return 0


BLINDSPOT_PILOT_LINK = (
    "https://buy.stripe.com/9B66oGfoZaEs0tAg67gfu1h"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=blindspot_pilot_99"
)

GAP_SCAN_CONSULTANT_LINK = (
    "https://buy.stripe.com/cNi5kC4Kl4g4ekq7zBgfu0a"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=pq_watch_19"
)
GAP_SCAN_BRIEF_LINK = (
    "https://buy.stripe.com/3cI9AS4KlbIwgsy2fhgfu08"
    "?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=pq_brief_49"
)
GAP_SCAN_SUBHOSTS = ("www", "api", "app", "auth", "mail", "vpn", "cdn", "edge", "portal")


def _cmd_blindspot(args: argparse.Namespace) -> int:
    """Free single-host pre-check that frames the $99 human-reviewed Blindspot Pilot."""
    targets = clean_hosts([args.domain])
    if not targets:
        raise ValueError("--domain must be one valid hostname, e.g. api.example.com")
    payload = scan_hosts(targets, workers=1, timeout=args.probe_timeout, openssl=args.openssl)
    row = (payload.get("results") or [{}])[0]
    host = row.get("host") or targets[0]
    pq_ok = bool(row.get("pq_kex"))
    if args.json:
        _emit_json(
            {
                "host": host,
                "scanned_at": payload.get("scanned_at"),
                "pq_hybrid_kex": pq_ok,
                "group": row.get("group"),
                "sig_alg": row.get("sig_alg"),
                "error": row.get("error"),
                "verdict": "PASS" if pq_ok else "FAIL",
                "pilot_price_usd": 99,
                "pilot_link": BLINDSPOT_PILOT_LINK,
            }
        )
        return 0 if pq_ok else 1
    print(f"Voidly Blindspot Pilot — free pre-check for {host}")
    print("-" * 72)
    print(f"  scanned_at: {payload.get('scanned_at')}")
    print(f"  hybrid PQ KEX (X25519MLKEM768): {'yes' if pq_ok else 'NO'}")
    print(f"  negotiated group: {row.get('group') or '-'}   sig alg: {row.get('sig_alg') or '-'}")
    if row.get("error"):
        print(f"  probe note: {row['error']}")
    print("-" * 72)
    print("  Pass/fail rule (same rule printed for every host, no editorializing):")
    print("    PASS = the TLS handshake negotiates a hybrid post-quantum KEX group.")
    print("    FAIL = classical-only X25519/P-256, or the probe could not complete.")
    print("  Limit: KEX only — CertificateVerify signatures and WebPKI chains are still classical.")
    print(f"  Free instant self-serve audit, no email: {PQ_AUDIT_UTM}")
    print("  Want a human-reviewed version for your own domain or ASN?")
    print("  $99 Blindspot Pilot — one domain/ASN, up to 5 hosts, a 1-page report with")
    print("  prioritized fixes, emailed to your Stripe receipt address within 2 business days.")
    print("  Checkout asks for the domain: it scopes the probe set and nothing else.")
    print("  Paying is the opt-in — no newsletter, no list, no resale.")
    print(f"  {BLINDSPOT_PILOT_LINK}")
    return 0 if pq_ok else 1


def _cmd_gap_scan(args: argparse.Namespace) -> int:
    """Free, no-email PQ Gap Scan for one client domain (verdict + one-click CTAs)."""
    domain = (args.domain or "").strip().lower().rstrip(".")
    if domain.startswith("https://") or domain.startswith("http://"):
        domain = domain.split("://", 1)[1].split("/", 1)[0]
    if not valid_hostname(domain):
        raise ValueError("--domain must be one valid hostname, e.g. example.com")
    hosts = [domain]
    if not domain.startswith("www."):
        hosts.append("www." + domain)
    hosts += [f"{sub}.{domain}" for sub in GAP_SCAN_SUBHOSTS if sub != "www"]
    targets = clean_hosts(hosts)[:10]
    payload = scan_hosts(targets, workers=min(args.workers, len(targets)), timeout=args.probe_timeout, openssl=args.openssl)
    rows = payload.get("results") or []
    answered = [r for r in rows if not r.get("error")]
    classical = [r for r in answered if not r.get("pq_kex")]
    hybrid = [r for r in answered if r.get("pq_kex")]
    if classical:
        verdict, reason = "GAP", f"{len(classical)} of {len(answered)} answering hosts negotiated classical-only key exchange"
    elif len(hybrid) >= 2:
        verdict, reason = "PASS", f"all {len(hybrid)} answering hosts negotiated hybrid post-quantum key exchange"
    else:
        verdict, reason = "INSUFFICIENT EVIDENCE", f"only {len(hybrid)} of {len(targets)} candidate hosts answered with hybrid KEX; a refusal is not a verdict"
    out = {
        "domain": domain,
        "scanned_at": payload.get("scanned_at"),
        "verdict": verdict,
        "reason": reason,
        "hosts_probed": len(targets),
        "hosts_answered": len(answered),
        "hybrid": len(hybrid),
        "classical": len(classical),
        "refused": len(rows) - len(answered),
        "rows": [
            {
                "host": r.get("host"),
                "pq_hybrid_kex": bool(r.get("pq_kex")),
                "group": r.get("group"),
                "sig_alg": r.get("sig_alg"),
                "error": r.get("error"),
            }
            for r in rows
        ],
        "reproduce": f"voidly-verify gap-scan --domain {domain}",
        "consultant_link": GAP_SCAN_CONSULTANT_LINK,
        "brief_link": GAP_SCAN_BRIEF_LINK,
    }
    if args.json:
        _emit_json(out)
        return 0 if verdict == "PASS" else (1 if verdict == "GAP" else 2)
    print(f"Voidly PQ Gap Scan - {domain}   verdict: {verdict}")
    print("-" * 72)
    print(f"  scanned_at: {out['scanned_at']}   hosts probed: {len(targets)}   answered: {len(answered)}")
    print(f"  {reason}")
    print("-" * 72)
    for r in rows:
        state = "REFUSED" if r.get("error") else ("hybrid" if r.get("pq_kex") else "CLASSICAL")
        detail = r.get("group") or (r.get("error") or "")[:44]
        print(f"  {r.get('host'):<34} {state:<9} {detail}   sig={r.get('sig_alg') or '-'}")
    print("-" * 72)
    print("  Rule: PASS = >=2 answering hosts, all hybrid KEX; GAP = any answering host classical-only;")
    print("        INSUFFICIENT EVIDENCE = 0-1 answering host (a refusal is not a verdict).")
    print("  Limit: KEX only. CertificateVerify signatures and WebPKI chains are still classical.")
    print(f"  Reproduce: voidly-verify gap-scan --domain {domain}")
    print("  Keep one client domain current: Voidly PQ Watch - $19/mo, monthly cited re-scan of your")
    print("  public endpoints with a changelog of what flipped (Stripe, cancel anytime):")
    print(f"    {GAP_SCAN_CONSULTANT_LINK}")
    print(f"  One-off dated brief for up to 10 hosts ($49): {GAP_SCAN_BRIEF_LINK}")
    return 0 if verdict == "PASS" else (1 if verdict == "GAP" else 2)


def _skeptic_fetch_raw(url: str, timeout: float) -> tuple[bytes, str]:
    """Fetch a public feed and return (raw bytes, sha256 hex). No auth, no cache."""
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "voidly-verify-skeptic"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise VoidlyClientError(f"HTTP {exc.code} from {url}", status_code=exc.code, url=url) from exc
    except urllib.error.URLError as exc:
        raise VoidlyClientError(f"Network error fetching {url}: {exc.reason}", url=url) from exc
    except TimeoutError as exc:
        raise VoidlyClientError(f"Timeout fetching {url} after {timeout:.1f}s", url=url) from exc
    return raw, hashlib.sha256(raw).hexdigest()


def _cmd_skeptic(args: argparse.Namespace) -> int:
    """Fetch 3 public feeds twice, hash both copies, and sample 3 falsifiable claims.

    Nothing here is signed and nothing is a certification: the value is that every
    claim below is re-derivable by the reader with curl + shasum against the same
    public URL, and the sampled records must survive two independent fetches.
    """
    base = args.base_url.rstrip("/")
    seed = getattr(args, "seed", None)
    feeds: dict[str, dict[str, Any]] = {}

    for key, path in SKEPTIC_FEEDS:
        url = base + path
        raw_a, sha_a = _skeptic_fetch_raw(url, args.timeout)
        raw_b, sha_b = _skeptic_fetch_raw(url, args.timeout)
        parsed = []
        for raw in (raw_a, raw_b):
            try:
                parsed.append(json.loads(raw))
            except json.JSONDecodeError as exc:
                raise VoidlyClientError(f"Invalid JSON from {url}: {exc}", url=url) from exc
        feeds[key] = {
            "url": url,
            "sha256_first_fetch": sha_a,
            "sha256_second_fetch": sha_b,
            "byte_identical_across_fetches": sha_a == sha_b,
            "bytes": len(raw_a),
            "data": parsed[0],
            "data_b": parsed[1],
        }

    if seed is None:
        seed = int(feeds["censorship_index"]["sha256_first_fetch"][:8], 16)
    rng = random.Random(int(seed))

    def _sample(data: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        """Build the 3 sampled claims from one fetch. Seeded, so both fetches pick the same records."""
        r = random.Random(int(seed))
        out: list[dict[str, Any]] = []
        countries = data["censorship_index"].get("countries") or []
        if countries:
            c = countries[r.randrange(len(countries))]
            out.append(
                {
                    "kind": "censorship_index",
                    "claim": (
                        f"{c.get('country')} ({c.get('code')}): score {c.get('score')}/100 "
                        f"({c.get('level')}), trend {c.get('trend')}, 7d samples {c.get('samples')}, "
                        f"ingestionAsOf {c.get('ingestionAsOf')}"
                    ),
                    "source_url": feeds["censorship_index"]["url"],
                    "reproduce": f"curl -sS {feeds['censorship_index']['url']} | shasum -a 256",
                }
            )
        fps = data["dpi_fingerprints"].get("fingerprints") or []
        if fps:
            fp = fps[r.randrange(len(fps))]
            out.append(
                {
                    "kind": "dpi_fingerprints",
                    "claim": (
                        f"DPI fingerprint: vendor={fp.get('vendor')} category={fp.get('category')} "
                        f"country_prior={fp.get('country_prior')} source={fp.get('public_source')}"
                    ),
                    "source_url": feeds["dpi_fingerprints"]["url"],
                    "reproduce": f"curl -sS {feeds['dpi_fingerprints']['url']} | shasum -a 256",
                }
            )
        sa = data["source_agreement"]
        out.append(
            {
                "kind": "source_agreement",
                "claim": (
                    "Atlas corroboration: agreement_rate_2plus="
                    f"{sa.get('agreement_rate_2plus')} over {sa.get('n_country_days_total')} country-days, "
                    f"confirmed corroboration={sa.get('confirmed_corroboration_rate')} "
                    f"(generated_at={sa.get('generated_at')})"
                ),
                "source_url": feeds["source_agreement"]["url"],
                "reproduce": f"curl -sS {feeds['source_agreement']['url']} | shasum -a 256",
            }
        )
        return out

    claims_a = _sample({k: v["data"] for k, v in feeds.items()})
    claims_b = _sample({k: v["data_b"] for k, v in feeds.items()})
    for i, cl in enumerate(claims_a):
        cl["identical_across_fetches"] = i < len(claims_b) and cl["claim"] == claims_b[i]["claim"]
    claims = claims_a
    claims_stable = bool(claims) and all(c["identical_across_fetches"] for c in claims)
    payload_hashes_stable = all(f["byte_identical_across_fetches"] for f in feeds.values())

    payload = {
        "schema": "voidly-skeptic-v1",
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": int(seed),
        "feeds": {
            k: {
                "url": v["url"],
                "bytes": v["bytes"],
                "sha256_first_fetch": v["sha256_first_fetch"],
                "sha256_second_fetch": v["sha256_second_fetch"],
                "byte_identical_across_fetches": v["byte_identical_across_fetches"],
            }
            for k, v in feeds.items()
        },
        "claims": claims,
        "claims_identical_across_fetches": claims_stable,
        "payload_hashes_identical_across_fetches": payload_hashes_stable,
        "honest_limit": (
            "Two fetches from one vantage point. Live feeds may re-serialize between fetches; "
            "what is checked is whether the 3 sampled claims come back identical both times and "
            "whether the sha256 you get by hand matches the one printed here. Not a certification."
        ),
    }

    if args.json:
        _emit_json(payload)
        return 0 if claims_stable else 1

    print("Voidly skeptic check — 3 claims, fetched twice, hashed, reproducible by hand")
    print(f"  checked_at: {payload['checked_at']}  seed: {payload['seed']}")
    print("-" * 78)
    for k, v in feeds.items():
        state = "byte-identical" if v["byte_identical_across_fetches"] else "re-serialized (live feed)"
        print(f"  {k:<18} {v['bytes']:>7} bytes  sha256(fetch 1) {v['sha256_first_fetch'][:16]}…  {state}")
    print("-" * 78)
    for i, cl in enumerate(claims, 1):
        mark = "ok" if cl["identical_across_fetches"] else "DIFFERS"
        print(f"  {i}. [{cl['kind']}] ({mark}) {cl['claim']}")
        print(f"     reproduce: {cl['reproduce']}")
    print("-" * 78)
    print(f"  3/3 sampled claims identical across both fetches: {'YES' if claims_stable else 'NO'}")
    print("  Limit: two fetches from one vantage point; not a certification.")
    if _cta_allowed():
        print("")
        print(SKEPTIC_OFFER_HINT)
    return 0 if claims_stable else 1


def build_parser() -> argparse.ArgumentParser:
    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument(
        "--json",
        dest="json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output",
    )
    sub_common.add_argument(
        "--base-url",
        dest="base_url",
        default=argparse.SUPPRESS,
        help="Voidly API base URL (default: https://api.voidly.ai)",
    )
    sub_common.add_argument(
        "--timeout",
        dest="timeout",
        type=float,
        default=argparse.SUPPRESS,
        help="HTTP timeout in seconds (default: 15)",
    )

    parser = argparse.ArgumentParser(
        prog="voidly-verify",
        description="Zero-dependency CLI to inspect & verify live global censorship, DPI midboxes, circumvention reachability, Sentinel webhooks, and Voidly VPN availability.",
        epilog=f"Open telemetry by Voidly Research · VPN plans: {VOIDLY_VPN_UTM}",
    )
    parser.add_argument("--version", action="version", version=f"voidly-verify {__version__}")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Voidly API base URL (default: https://api.voidly.ai)")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds (default: 15)")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")

    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", parents=[sub_common], help="Run full live 8-endpoint health, freshness, source & schema audit")
    p_audit.set_defaults(func=_cmd_audit)

    p_sources = sub.add_parser("sources", parents=[sub_common], help="Inspect Voidly first-party probes (voidly_probes), 4-source corroboration & network depth")
    p_sources.set_defaults(func=_cmd_sources)

    p_country = sub.add_parser("country", parents=[sub_common], help="Inspect live censorship, DPI priors, and evasion telemetry for a country")
    p_country.add_argument("code", help="2-letter ISO country code (e.g. RU, CN, IR, TR, US)")
    p_country.set_defaults(func=_cmd_country)

    p_dpi = sub.add_parser("dpi", parents=[sub_common], help="List live DPI vendor fingerprints or match an observation locally")
    p_dpi.add_argument("--country", help="2-letter ISO country code (e.g. RU, CN, IR)")
    p_dpi.add_argument("--method", help="Blocking method tag (e.g. tcp-reset, tcp-timeout, dns-blocking)")
    p_dpi.add_argument("--signal", help="Signal type (e.g. block, interference, http-blocking-tcp-reset)")
    p_dpi.add_argument("--text", help="Observed domain, SNI, or upstream claim text (e.g. x.com)")
    p_dpi.add_argument("--catalog", help="Optional path to offline DPI fingerprints JSON file")
    p_dpi.set_defaults(func=_cmd_dpi)

    p_ev = sub.add_parser("evasion", parents=[sub_common], help="Inspect live 30-day circumvention tool reachability leaderboard")
    p_ev.add_argument("--country", help="Optional 2-letter ISO country code for per-tool breakdown")
    p_ev.add_argument("--top", type=int, default=15, help="Rows to display for global leaderboard (default: 15)")
    p_ev.set_defaults(func=_cmd_evasion)

    p_vpn = sub.add_parser("vpn", parents=[sub_common], help="Verify live Voidly Secure VPN region availability and freshness")
    p_vpn.add_argument(
        "--strict",
        action="store_true",
        help="Fail unless every region reports status=available (default: degraded fleet passes with warnings)",
    )
    p_vpn.set_defaults(func=_cmd_vpn)

    p_pq = sub.add_parser(
        "pq-tls",
        parents=[sub_common],
        help="Measure hybrid post-quantum TLS 1.3 readiness (X25519MLKEM768) across public hosts",
    )
    p_pq.add_argument("--hosts", help="Comma-separated hostnames to probe (default: built-in 82-host sample)")
    p_pq.add_argument("--hosts-file", help="Path to a newline-delimited hostname file ('#' comments allowed)")
    p_pq.add_argument("--workers", type=int, default=12, help="Concurrent probes (default: 12)")
    p_pq.add_argument("--probe-timeout", type=float, default=9.0, help="Per-host TLS handshake timeout in seconds (default: 9)")
    p_pq.add_argument("--openssl", help="Path to an OpenSSL >= 3.5 binary (default: auto-detect)")
    p_pq.add_argument("-o", "--output", help="Write the full JSON payload to this path")
    p_pq.add_argument("--fail-on-classical", action="store_true", help="Exit 1 if any host negotiated classical-only KEX")
    p_pq.add_argument(
        "--markdown",
        action="store_true",
        help="Print a paste-ready GitHub issue body instead of the table (pipe it straight into your tracker)",
    )
    p_pq.set_defaults(func=_cmd_pq_tls)

    p_blind = sub.add_parser(
        "blindspot",
        parents=[sub_common],
        help="Free 1-host pre-check, then the $99 human-reviewed Blindspot Pilot (1 domain/ASN, up to 5 hosts)",
    )
    p_blind.add_argument("--domain", required=True, help="Hostname to pre-check, e.g. api.example.com")
    p_blind.add_argument("--probe-timeout", type=float, default=9.0, help="Per-host TLS handshake timeout in seconds (default: 9)")
    p_blind.add_argument("--openssl", help="Path to an OpenSSL >= 3.5 binary (default: auto-detect)")
    p_blind.set_defaults(func=_cmd_blindspot)
    p_gap = sub.add_parser(
        "gap-scan",
        parents=[sub_common],
        help="Free no-email PQ Gap Scan for one client domain: PASS / GAP / INSUFFICIENT EVIDENCE + cited rows",
    )
    p_gap.add_argument("--domain", required=True, help="Domain to scan, e.g. example.com (probes example.com, www., api., app., auth., mail., vpn., cdn., edge., portal.)")
    p_gap.add_argument("--workers", type=int, default=8, help="Concurrent probes (default: 8)")
    p_gap.add_argument("--probe-timeout", type=float, default=9.0, help="Per-host TLS handshake timeout in seconds (default: 9)")
    p_gap.add_argument("--openssl", help="Path to an OpenSSL >= 3.5 binary (default: auto-detect)")
    p_gap.set_defaults(func=_cmd_gap_scan)

    p_hmac = sub.add_parser("hmac", parents=[sub_common], help="Verify a Voidly Sentinel X-Voidly-Signature HMAC-SHA256 webhook")
    p_hmac.add_argument("--payload", required=True, help="Path to raw webhook request body file")
    p_hmac.add_argument("--signature", required=True, help="X-Voidly-Signature header value (sha256=<hex>)")
    p_hmac.add_argument("--secret-env", default="VOIDLY_HMAC_SECRET", help="Environment variable holding HMAC secret")
    p_hmac.add_argument("--secret", help="Direct secret string (prefer --secret-env in production)")
    p_hmac.set_defaults(func=_cmd_hmac)

    p_atlas = sub.add_parser(
        "atlas",
        help="Free, cite-able Atlas country risk check (raw live data, unsigned)",
    )
    atlas_sub = p_atlas.add_subparsers(dest="atlas_cmd", required=True)
    p_atlas_check = atlas_sub.add_parser(
        "check",
        parents=[sub_common],
        help="Print your country's live Atlas censorship, DPI-prior and evasion signals as free JSON/text",
    )
    p_atlas_check.add_argument(
        "--country",
        help="2-letter ISO code (default: auto-detected from the Voidly edge trace, no third-party geo lookup)",
    )
    p_atlas_check.add_argument(
        "--risk",
        action="store_true",
        help="Include the risk-band summary line (the free report always prints it; flag kept for clarity)",
    )
    p_atlas_check.set_defaults(func=_cmd_atlas_check)

    p_skep = sub.add_parser(
        "skeptic",
        parents=[sub_common],
        help="Fetch 3 public Atlas feeds twice, hash them, and print 3 claims you can re-derive with curl + shasum",
    )
    p_skep.add_argument("--seed", type=int, help="Sampling seed (default: derived from the live index sha256 so anyone gets the same 3 records)")
    p_skep.set_defaults(func=_cmd_skeptic)

    p_snap = sub.add_parser("snapshot", parents=[sub_common], help="Capture a tamper-evident SHA-256 snapshot of live public observatory data")
    p_snap.add_argument("-o", "--output", required=True, help="Output JSON snapshot file path")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_diff = sub.add_parser("diff", parents=[sub_common], help="Verify two SHA-256 snapshots offline and diff censorship, DPI & VPN changes")
    p_diff.add_argument("before", help="Earlier snapshot JSON path")
    p_diff.add_argument("after", help="Later snapshot JSON path")
    p_diff.add_argument("--min-score-delta", type=int, default=1, help="Minimum score change to report (default: 1)")
    p_diff.add_argument("--verify-only", action="store_true", help="Only verify SHA-256 receipt integrity")
    p_diff.set_defaults(func=_cmd_diff)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (VoidlyClientError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
