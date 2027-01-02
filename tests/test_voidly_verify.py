"""Offline deterministic tests for voidly-verify (zero network calls)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from voidly_verify import (
    VoidlyClient,
    build_country_risk_report,
    build_snapshot_receipt,
    diff_snapshots,
    lookup_country_dossier,
    score_dpi_observation,
    sign_sentinel_payload,
    verify_censorship_index,
    verify_dpi_catalog,
    verify_evasion_leaderboard,
    verify_health,
    verify_network_depth,
    verify_sentinel_manifest,
    verify_sentinel_signature,
    verify_snapshot_receipt,
    verify_source_agreement,
    verify_vpn_availability,
)
from voidly_verify.cli import (
    CTA_OPT_OUT_ENV,
    PQ_AUDIT_UTM,
    PQ_CLASSICAL_HINT,
    PQ_PROOF_MONTH_1CLICK_UTM,
    PQ_SHIELD_UTM,
    PQ_FIX_RECEIPT_UTM,
    PQ_FIX_SAMPLE_UTM,
    PRO_CTA_LINE,
    VOIDLY_VPN_UTM,
    main as cli_main,
)

SAMPLE_DPI_FINGERPRINTS = [
    {
        "vendor": "Russia TSPU",
        "vendor_slug": "russia-tspu",
        "category": "state-deployed-dpi",
        "confidence_floor": 0.55,
        "country_prior": ["RU"],
        "signal_type_in": ["block", "http-blocking-tcp-reset"],
        "blocking_method_in": ["tcp-reset", "tcp-timeout"],
        "upstream_claim_regex": r"(twitter|x\.com|signal|tor)",
        "weights": {
            "country_prior_hit": 0.4,
            "signal_type_hit": 0.2,
            "blocking_method_hit": 0.2,
            "regex_hit": 0.2,
        },
        "public_source": "arXiv:2203.04534",
        "what_it_is": "State-mandated ISP DPI midbox.",
    },
    {
        "vendor": "Generic Appliance A",
        "vendor_slug": "appliance-a",
        "category": "commercial-dpi-appliance",
        "confidence_floor": 0.55,
        "country_prior": ["RU", "AE"],
        "signal_type_in": ["block"],
        "blocking_method_in": ["tcp-reset"],
        "upstream_claim_regex": r"(other-domain)",
        "weights": {
            "country_prior_hit": 0.6,
            "signal_type_hit": 0.2,
            "blocking_method_hit": 0.2,
            "regex_hit": 0.2,
        },
        "public_source": "Public report",
        "what_it_is": "Commercial DPI appliance.",
    },
]

SAMPLE_HEALTH = {
    "status": "healthy",
    "timestamp": "2026-12-20T17:45:00Z",
    "services": {"ml": {"status": "healthy", "code": 200}, "data": {"status": "healthy", "code": 200}},
    "worker": {"version": "2.0.0", "version_id": "abc-123"},
}

SAMPLE_VPN = {
    "schema": "voidly-vpn-availability/v1",
    "observed_at": "2026-12-20T17:45:00Z",
    "fresh_for_seconds": 15,
    "scope": "node-control-health",
    "status": "available",
    "regions": [
        {"id": "eu-west-1", "city": "Frankfurt", "country": "Germany", "status": "available"},
        {"id": "us-east-1", "city": "New York", "country": "United States", "status": "available"},
    ],
}

SAMPLE_INDEX = {
    "dataset_version": "2026.12.20",
    "dataAsOf": "2026-12-20T16:30:00Z",
    "dataAgeHours": 1.2,
    "dataStale": False,
    "scoring": {"scoringVersion": "2026.10-eb-k10-w7"},
    "metadata": {"totalCountries": 2, "totalSamples": 50000},
    "summary": {
        "severeCount": 0,
        "highCount": 1,
        "mediumCount": 0,
        "lowCount": 1,
        "freeCount": 0,
        "unmeasuredCount": 0,
    },
    "countries": [
        {
            "rank": 1,
            "country": "China",
            "code": "CN",
            "score": 55,
            "level": "high",
            "trend": "stable",
            "samples": 40000,
            "ingestionAsOf": "2026-12-20T16:30:00Z",
            "blocked": ["Signal", "Tor"],
            "lowConfidence": False,
        },
        {
            "rank": 2,
            "country": "Russia",
            "code": "RU",
            "score": 18,
            "level": "low",
            "trend": "stable",
            "samples": 10000,
            "ingestionAsOf": "2026-12-20T16:30:00Z",
            "blocked": ["Tor"],
            "lowConfidence": False,
        },
    ],
}


class TestDPIFingerprintScoring(unittest.TestCase):
    def test_exact_weighted_match(self) -> None:
        res = score_dpi_observation(
            SAMPLE_DPI_FINGERPRINTS,
            country="ru",
            signal_type="block",
            blocking_method="tcp-reset",
            text="https://x.com/test",
        )
        self.assertIsNotNone(res["winner"])
        self.assertEqual(res["winner"]["vendor_slug"], "russia-tspu")
        self.assertAlmostEqual(res["winner"]["score"], 1.0)
        self.assertTrue(res["winner"]["matched"])
        self.assertEqual(
            set(res["winner"]["hits"].keys()),
            {"country_prior_hit", "signal_type_hit", "blocking_method_hit", "regex_hit"},
        )

    def test_tie_break_prefers_regex_specificity(self) -> None:
        # Both score 0.60, but russia-tspu has a regex_hit while appliance-a only has country_prior.
        res = score_dpi_observation(
            SAMPLE_DPI_FINGERPRINTS,
            country="RU",
            text="x.com",
        )
        self.assertEqual(res["winner"]["vendor_slug"], "russia-tspu")
        self.assertAlmostEqual(res["winner"]["score"], 0.6)

    def test_below_confidence_floor_returns_no_winner(self) -> None:
        res = score_dpi_observation(
            SAMPLE_DPI_FINGERPRINTS,
            country="US",
            blocking_method="tcp-reset",
        )
        self.assertIsNone(res["winner"])
        self.assertEqual(res["matched_count"], 0)
        self.assertGreater(len(res["candidates"]), 0)


class TestSentinelHMACAndSnapshots(unittest.TestCase):
    def test_hmac_sign_and_verify_roundtrip(self) -> None:
        payload = b'{"schema":"voidly-sentinel-alert/v1","country":"IR","risk":0.82}'
        secret = "test-webhook-secret-key"
        sig = sign_sentinel_payload(payload, secret)
        self.assertTrue(sig.startswith("sha256="))

        ok = verify_sentinel_signature(payload, sig, secret)
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["reason"], "ok")

        # Tampered single byte MUST fail
        bad = verify_sentinel_signature(payload + b" ", sig, secret)
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["reason"], "signature_mismatch")

        # Malformed header / empty secret MUST fail cleanly
        self.assertFalse(verify_sentinel_signature(payload, "md5=deadbeef", secret)["valid"])
        self.assertFalse(verify_sentinel_signature(payload, sig, "")["valid"])

    def test_snapshot_receipt_verify_and_tamper_detection(self) -> None:
        snap = build_snapshot_receipt(
            base_url="https://api.voidly.ai",
            health=SAMPLE_HEALTH,
            vpn_availability=SAMPLE_VPN,
            censorship_index=SAMPLE_INDEX,
            dpi_fingerprints={"schema": "voidly-dpi-fingerprints/v1", "n_fingerprints": 2, "fingerprints": SAMPLE_DPI_FINGERPRINTS},
            captured_at_utc="2026-12-20T17:45:00Z",
        )
        check = verify_snapshot_receipt(snap)
        self.assertTrue(check["valid"])
        self.assertEqual(check["errors"], [])

        # Tamper with nested score -> MUST fail both section and receipt SHA-256
        tampered = json.loads(json.dumps(snap))
        tampered["sections"]["censorship_index"]["countries"][0]["score"] = 99
        bad = verify_snapshot_receipt(tampered)
        self.assertFalse(bad["valid"])
        self.assertIn("section_digest_mismatch:censorship_index", bad["errors"])
        self.assertIn("receipt_sha256_mismatch", bad["errors"])

    def test_snapshot_diff_detects_country_dpi_and_vpn_shifts(self) -> None:
        snap1 = build_snapshot_receipt(
            base_url="https://api.voidly.ai",
            vpn_availability=SAMPLE_VPN,
            censorship_index=SAMPLE_INDEX,
            dpi_fingerprints={"fingerprints": SAMPLE_DPI_FINGERPRINTS[:1]},
            captured_at_utc="2026-12-19T12:00:00Z",
        )
        idx2 = json.loads(json.dumps(SAMPLE_INDEX))
        idx2["countries"][1]["score"] = 31
        idx2["countries"][1]["level"] = "medium"
        idx2["countries"][1]["blocked"].append("Signal")

        vpn2 = json.loads(json.dumps(SAMPLE_VPN))
        vpn2["regions"][1]["status"] = "degraded"

        snap2 = build_snapshot_receipt(
            base_url="https://api.voidly.ai",
            vpn_availability=vpn2,
            censorship_index=idx2,
            dpi_fingerprints={"fingerprints": SAMPLE_DPI_FINGERPRINTS},
            captured_at_utc="2026-12-20T12:00:00Z",
        )

        diff = diff_snapshots(snap1, snap2)
        self.assertEqual(len(diff["censorship_changes"]), 1)
        ru = diff["censorship_changes"][0]
        self.assertEqual(ru["code"], "RU")
        self.assertEqual(ru["score_delta"], 13)
        self.assertEqual(ru["newly_blocked"], ["Signal"])
        self.assertEqual(diff["dpi_catalog_changes"]["added"], ["appliance-a"])
        self.assertEqual(diff["vpn_region_changes"], [{"region_id": "us-east-1", "before": "available", "after": "degraded"}])


class TestEndpointVerifiersAndCLI(unittest.TestCase):
    def test_client_rejects_remote_plaintext_http(self) -> None:
        with self.assertRaises(ValueError):
            VoidlyClient(base_url="http://api.voidly.ai")
        c = VoidlyClient(base_url="http://127.0.0.1:8787")
        self.assertEqual(c.base_url, "http://127.0.0.1:8787")

    def test_verify_health_and_vpn_freshness(self) -> None:
        self.assertTrue(verify_health(SAMPLE_HEALTH).ok)
        now = dt.datetime(2026, 12, 20, 17, 45, 5, tzinfo=dt.timezone.utc)
        fresh = verify_vpn_availability(SAMPLE_VPN, now_utc=now)
        self.assertTrue(fresh.ok)
        self.assertEqual(fresh.details["available_regions"], 2)

        stale_now = dt.datetime(2026, 12, 20, 18, 10, 0, tzinfo=dt.timezone.utc)
        stale = verify_vpn_availability(SAMPLE_VPN, now_utc=stale_now)
        self.assertFalse(stale.ok)

    def test_verify_vpn_availability_tolerates_degraded_fleet_unless_strict(self) -> None:
        now = dt.datetime(2026, 12, 20, 17, 45, 5, tzinfo=dt.timezone.utc)
        degraded = json.loads(json.dumps(SAMPLE_VPN))
        degraded["status"] = "degraded"
        degraded["regions"][1]["status"] = "degraded"

        relaxed = verify_vpn_availability(degraded, now_utc=now)
        self.assertTrue(relaxed.ok)
        self.assertEqual(relaxed.details["available_regions"], 1)
        self.assertEqual(relaxed.details["unavailable_regions"], ["us-east-1"])
        self.assertTrue(any("us-east-1" in w for w in relaxed.warnings))

        strict = verify_vpn_availability(degraded, now_utc=now, strict=True)
        self.assertFalse(strict.ok)
        self.assertTrue(strict.details["strict"])

        # A hard outage status is never tolerated, even without --strict.
        down = json.loads(json.dumps(SAMPLE_VPN))
        down["status"] = "unavailable"
        self.assertFalse(verify_vpn_availability(down, now_utc=now).ok)

        # Zero available regions fails.
        none_avail = json.loads(json.dumps(SAMPLE_VPN))
        none_avail["status"] = "degraded"
        for r in none_avail["regions"]:
            r["status"] = "degraded"
        self.assertFalse(verify_vpn_availability(none_avail, now_utc=now).ok)

    def test_cli_vpn_strict_flag_exit_codes(self) -> None:
        from voidly_verify import cli

        degraded = json.loads(json.dumps(SAMPLE_VPN))
        degraded["status"] = "degraded"
        degraded["regions"][1]["status"] = "degraded"
        degraded["observed_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        class _StubClient:
            def __init__(self, **kwargs):
                pass

            def vpn_availability(self):
                return degraded

        orig = cli.VoidlyClient
        cli.VoidlyClient = _StubClient
        try:
            self.assertEqual(cli.main(["vpn"]), 0)
            self.assertEqual(cli.main(["vpn", "--strict"]), 1)
        finally:
            cli.VoidlyClient = orig

    def test_verify_censorship_index_dpi_evasion_manifest(self) -> None:
        self.assertTrue(verify_censorship_index(SAMPLE_INDEX).ok)
        self.assertTrue(
            verify_dpi_catalog(
                {
                    "schema": "voidly-dpi-fingerprints/v1",
                    "version": "v1.0",
                    "n_fingerprints": 2,
                    "vendor_categories": ["state-deployed-dpi"],
                    "fingerprints": SAMPLE_DPI_FINGERPRINTS,
                }
            ).ok
        )
        self.assertTrue(
            verify_evasion_leaderboard(
                {
                    "schema": "voidly-evasion-leaderboard/v1",
                    "n_countries": 1,
                    "lookback_days": 30,
                    "leaderboard": [{"country_code": "RU"}],
                }
            ).ok
        )
        self.assertTrue(
            verify_sentinel_manifest(
                {
                    "alert_payload_schema": "voidly-sentinel-alert/v1",
                    "alert_signature_scheme": "HMAC-SHA256 over POST body",
                    "endpoints": [{"path": "/v1/sentinel/global_heatmap"}],
                }
            ).ok
        )

    def test_verify_source_agreement_and_network_depth(self) -> None:
        sa = verify_source_agreement(
            {
                "schema": "voidly-cross-source-agreement/v1",
                "ok": True,
                "window_days": 365,
                "sources": ["ooni", "ioda", "censoredplanet", "voidly_probes"],
                "n_country_days_total": 20497,
                "n_country_days_with_2plus_sources": 5263,
                "confirmed_corroboration_rate": 0.5443,
                "per_source_marginals": {"voidly_probes": {"n_present": 2433, "rate": 0.1187}},
            }
        )
        self.assertTrue(sa.ok)
        self.assertIn("voidly_probes=2,433", sa.summary)

        # Must fail if voidly_probes is absent
        bad_sa = verify_source_agreement(
            {
                "schema": "voidly-cross-source-agreement/v1",
                "ok": True,
                "sources": ["ooni"],
                "per_source_marginals": {},
            }
        )
        self.assertFalse(bad_sa.ok)

        nd = verify_network_depth(
            {
                "count": 2,
                "countries": [
                    {"country_code": "RU", "depth_band": "deep", "distinct_networks": 923, "evidence_rows": 30439},
                    {"country_code": "CN", "depth_band": "deep", "distinct_networks": 40, "evidence_rows": 5359},
                ],
            }
        )
        self.assertTrue(nd.ok)
        self.assertEqual(nd.details["total_distinct_networks"], 963)

    def test_readme_credits_voidly_first_party_probe_network(self) -> None:
        """Guardrail: public docs must never erase Voidly's own probe network."""
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("voidly_probes", readme)
        self.assertIn("Voidly Probes", readme)
        self.assertNotIn("7-day OONI probes", readme)

    def test_country_dossier_lookup(self) -> None:
        dossier = lookup_country_dossier(
            "ru",
            censorship_index=SAMPLE_INDEX,
            dpi_catalog={"fingerprints": SAMPLE_DPI_FINGERPRINTS},
            evasion_country={"tools": []},
            network_depth={"countries": [{"country_code": "RU", "depth_band": "deep", "distinct_networks": 923, "evidence_rows": 30439}]},
        )
        self.assertEqual(dossier["country_code"], "RU")
        self.assertEqual(dossier["censorship_index"]["score"], 18)
        self.assertEqual(dossier["network_depth"]["distinct_networks"], 923)
        self.assertEqual(len(dossier["dpi_priors"]), 2)

    def test_cli_offline_dpi_hmac_and_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cat = tdir / "dpi.json"
            cat.write_text(json.dumps({"fingerprints": SAMPLE_DPI_FINGERPRINTS}), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "dpi",
                        "--catalog",
                        str(cat),
                        "--country",
                        "RU",
                        "--method",
                        "tcp-reset",
                        "--signal",
                        "block",
                        "--text",
                        "x.com",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["winner"]["vendor_slug"], "russia-tspu")

            payload_path = tdir / "alert.json"
            raw_alert = b'{"country":"RU","risk":0.71}'
            payload_path.write_bytes(raw_alert)
            sig = sign_sentinel_payload(raw_alert, "unit-secret")

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(
                    [
                        "hmac",
                        "--payload",
                        str(payload_path),
                        "--signature",
                        sig,
                        "--secret",
                        "unit-secret",
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["valid"])

            s1 = tdir / "s1.json"
            s2 = tdir / "s2.json"
            snap = build_snapshot_receipt(
                base_url="https://api.voidly.ai",
                vpn_availability=SAMPLE_VPN,
                censorship_index=SAMPLE_INDEX,
                captured_at_utc="2026-12-20T17:00:00Z",
            )
            s1.write_text(json.dumps(snap), encoding="utf-8")
            s2.write_text(json.dumps(snap), encoding="utf-8")
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = cli_main(["diff", str(s1), str(s2), "--json"])
            self.assertEqual(rc3, 0)
            self.assertEqual(json.loads(buf3.getvalue())["censorship_changes"], [])


class TtyBuffer(io.StringIO):
    """StringIO that claims to be an interactive terminal (like a real user's shell)."""

    def isatty(self) -> bool:  # noqa: D401 - stdlib protocol
        return True


class TestCliProCta(unittest.TestCase):
    """The pricing footer line is human-only: never in JSON, pipes, CI, or opt-out."""

    def _catalog(self, tdir: Path) -> Path:
        cat = tdir / "dpi.json"
        cat.write_text(json.dumps({"fingerprints": SAMPLE_DPI_FINGERPRINTS}), encoding="utf-8")
        return cat

    def test_cta_printed_on_interactive_human_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cat = self._catalog(Path(tmp))
            buf = TtyBuffer()
            with redirect_stdout(buf):
                rc = cli_main(["dpi", "--catalog", str(cat)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertTrue(out.rstrip().endswith(VOIDLY_VPN_UTM))
            self.assertIn(PRO_CTA_LINE, out)
            self.assertEqual(out.count(VOIDLY_VPN_UTM), 1)

    def test_cta_matches_local_observation_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cat = self._catalog(Path(tmp))
            buf = TtyBuffer()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "dpi", "--catalog", str(cat), "--country", "RU",
                        "--method", "tcp-reset", "--signal", "block", "--text", "x.com",
                    ]
                )
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("MATCH: Russia TSPU", out)
            self.assertEqual(out.count(VOIDLY_VPN_UTM), 1)

    def test_no_cta_in_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cat = self._catalog(Path(tmp))
            buf = TtyBuffer()
            with redirect_stdout(buf):
                rc = cli_main(["dpi", "--catalog", str(cat), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue()), {"fingerprints": SAMPLE_DPI_FINGERPRINTS})
            self.assertNotIn("voidly.ai/pricing", buf.getvalue())

    def test_no_cta_when_stdout_is_redirected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cat = self._catalog(Path(tmp))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["dpi", "--catalog", str(cat)])
            self.assertEqual(rc, 0)
            self.assertNotIn(VOIDLY_VPN_UTM, buf.getvalue())

    def test_no_cta_with_opt_out_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cat = self._catalog(Path(tmp))
            buf = TtyBuffer()
            with mock.patch.dict(os.environ, {CTA_OPT_OUT_ENV: "1"}):
                with redirect_stdout(buf):
                    rc = cli_main(["dpi", "--catalog", str(cat)])
            self.assertEqual(rc, 0)
            self.assertNotIn(VOIDLY_VPN_UTM, buf.getvalue())

    def test_offline_verification_commands_never_print_cta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            payload_path = tdir / "alert.json"
            raw_alert = b'{"country":"RU","risk":0.71}'
            payload_path.write_bytes(raw_alert)
            sig = sign_sentinel_payload(raw_alert, "unit-secret")
            buf = TtyBuffer()
            with redirect_stdout(buf):
                rc = cli_main(
                    ["hmac", "--payload", str(payload_path), "--signature", sig, "--secret", "unit-secret"]
                )
            self.assertEqual(rc, 0)
            self.assertNotIn(VOIDLY_VPN_UTM, buf.getvalue())

            snap = build_snapshot_receipt(
                base_url="https://api.voidly.ai",
                vpn_availability=SAMPLE_VPN,
                censorship_index=SAMPLE_INDEX,
                captured_at_utc="2026-12-20T17:00:00Z",
            )
            s1 = tdir / "s1.json"
            s2 = tdir / "s2.json"
            s1.write_text(json.dumps(snap), encoding="utf-8")
            s2.write_text(json.dumps(snap), encoding="utf-8")
            buf2 = TtyBuffer()
            with redirect_stdout(buf2):
                rc2 = cli_main(["diff", str(s1), str(s2)])
            self.assertEqual(rc2, 0)
            self.assertNotIn(VOIDLY_VPN_UTM, buf2.getvalue())


class TestPQTLSReadiness(unittest.TestCase):
    """Offline, deterministic coverage for the pq-tls readiness probe (no network)."""

    PQ_OUTPUT = (
        "Connecting to google.com:443\n"
        "depth=2 C = US, O = Google Trust Services, CN = WR2\n"
        "---\n"
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Server Temp Key: X25519MLKEM768, 384 bits\n"
        "Negotiated TLS1.3 group: X25519MLKEM768\n"
        "Peer signature type: ECDSA\n"
    )
    CLASSICAL_OUTPUT = (
        "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
        "Negotiated TLS1.3 group: X25519\n"
        "Peer signature type: RSA-PSS\n"
    )

    def test_parse_hybrid_handshake(self) -> None:
        from voidly_verify.pq_tls import parse_handshake_output

        rec = parse_handshake_output(self.PQ_OUTPUT)
        self.assertTrue(rec["pq_kex"])
        self.assertEqual(rec["group"], "X25519MLKEM768")
        self.assertEqual(rec["tls_version"], "TLSv1.3")
        self.assertEqual(rec["sig_alg"], "ECDSA")
        self.assertIsNone(rec["error"])

    def test_parse_classical_only_handshake(self) -> None:
        from voidly_verify.pq_tls import parse_handshake_output

        rec = parse_handshake_output(self.CLASSICAL_OUTPUT)
        self.assertFalse(rec["pq_kex"])
        self.assertEqual(rec["group"], "X25519")
        self.assertEqual(rec["sig_alg"], "RSA-PSS")
        self.assertIsNone(rec["error"])

    def test_parse_error_conditions(self) -> None:
        from voidly_verify.pq_tls import parse_handshake_output

        self.assertEqual(parse_handshake_output("__TIMEOUT__")["error"], "timeout")
        self.assertEqual(parse_handshake_output("__ERR__")["error"], "probe_error")
        self.assertEqual(
            parse_handshake_output("connect:errno=61 Connection refused")["error"], "refused"
        )
        self.assertEqual(
            parse_handshake_output("getaddrinfo: Name or service not known")["error"], "dns"
        )
        self.assertEqual(parse_handshake_output("")["error"], "no_handshake")

    def test_clean_hosts_dedupes_and_filters(self) -> None:
        from voidly_verify.pq_tls import clean_hosts

        cleaned = clean_hosts(
            [" Google.COM ", "google.com", "", "bad host!", "-leading.example", "1.1.1.1", "a..b"]
        )
        self.assertEqual(cleaned, ["google.com", "1.1.1.1"])

    def test_openssl_version_gate_rejects_libressl(self) -> None:
        from voidly_verify import pq_tls

        def fake_run(stdout: str):
            return mock.Mock(stdout=stdout, stderr="", returncode=0)

        with mock.patch.object(pq_tls.subprocess, "run", return_value=fake_run("OpenSSL 3.5.9 29 Sep 2026\n")):
            self.assertEqual(pq_tls.openssl_version_tuple("/bin/x"), (3, 5, 9))
            self.assertTrue(pq_tls.supports_hybrid_pq("/bin/x"))
        with mock.patch.object(pq_tls.subprocess, "run", return_value=fake_run("OpenSSL 3.4.1 1 Jan 2025\n")):
            self.assertFalse(pq_tls.supports_hybrid_pq("/bin/x"))
        with mock.patch.object(pq_tls.subprocess, "run", return_value=fake_run("LibreSSL 3.3.6\n")):
            self.assertIsNone(pq_tls.openssl_version_tuple("/bin/x"))
            self.assertFalse(pq_tls.supports_hybrid_pq("/bin/x"))

    def test_scan_hosts_payload_is_pii_free_and_sorted(self) -> None:
        from voidly_verify import pq_tls

        with mock.patch.object(pq_tls, "resolve_openssl", return_value="/usr/bin/openssl"), mock.patch.object(
            pq_tls, "probe_host", side_effect=lambda h, b, t: {"host": h, **pq_tls.parse_handshake_output("")}
        ):
            payload = pq_tls.scan_hosts(["b.example", "a.example"], workers=2, timeout=1.0)
        self.assertEqual(payload["schema"], "voidly-pq-tls-readiness/v1")
        self.assertEqual(payload["hosts_total"], 2)
        self.assertEqual(payload["pq_hybrid_ok"], 0)
        self.assertEqual(payload["probe_errors"], 2)
        self.assertEqual([r["host"] for r in payload["results"]], ["a.example", "b.example"])

    def test_cli_pq_tls_fail_on_classical_exit_codes(self) -> None:
        from voidly_verify import cli

        stub = {
            "schema": "voidly-pq-tls-readiness/v1",
            "scanned_at": "2026-12-24T17:00:00Z",
            "probe": "openssl s_client -tls1_3 -groups X25519MLKEM768:X25519",
            "vantage": "single host, single point in time",
            "hosts_total": 1,
            "pq_hybrid_ok": 0,
            "pq_hybrid_absent": 1,
            "probe_errors": 0,
            "duration_sec": 0.1,
            "results": [
                {
                    "host": "example.com",
                    "pq_kex": False,
                    "group": "X25519",
                    "tls_version": "TLSv1.3",
                    "sig_alg": "RSA-PSS",
                    "error": None,
                }
            ],
        }
        orig = cli.scan_hosts
        cli.scan_hosts = lambda *a, **k: stub
        try:
            buf = TtyBuffer()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com"]), 0)
            self.assertIn("X25519MLKEM768", buf.getvalue())
            self.assertEqual(
                cli.main(["pq-tls", "--hosts", "example.com", "--fail-on-classical"]), 1
            )
            bufj = TtyBuffer()
            with redirect_stdout(bufj):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com", "--json"]), 0)
            self.assertEqual(json.loads(bufj.getvalue())["hosts_total"], 1)
        finally:
            cli.scan_hosts = orig

    def _pq_stub(self, absent: int) -> dict:
        return {
            "schema": "voidly-pq-tls-readiness/v1",
            "scanned_at": "2026-12-28T18:00:00Z",
            "probe": "openssl s_client -tls1_3 -groups X25519MLKEM768:X25519",
            "vantage": "single host, single point in time",
            "hosts_total": 1,
            "pq_hybrid_ok": 0,
            "pq_hybrid_absent": absent,
            "probe_errors": 0,
            "duration_sec": 0.1,
            "results": [
                {
                    "host": "example.com",
                    "pq_kex": False,
                    "group": "X25519",
                    "tls_version": "TLSv1.3",
                    "sig_alg": "RSA-PSS",
                    "error": None,
                }
            ],
        }

    def test_classical_hint_prints_on_redirected_stdout_but_not_json(self) -> None:
        from voidly_verify import cli

        orig = cli.scan_hosts
        cli.scan_hosts = lambda *a, **k: self._pq_stub(1)
        try:
            # Plain StringIO (not a tty) == CI log: the hint must still appear.
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com"]), 0)
            out = buf.getvalue()
            self.assertIn(PQ_CLASSICAL_HINT, out)
            # Lean FAIL footer (0.2.19): one free CTA + one paid one-click CTA,
            # plus a single "read first" link that lists the rest of the ladder.
            self.assertIn(PQ_AUDIT_UTM, out)
            self.assertIn(PQ_PROOF_MONTH_1CLICK_UTM, out)
            self.assertIn("buy.stripe.com/14A9AS3Ghh2Q5NUg67gfu0B", out)
            self.assertIn("$1/month Voidly VPN Pro", out)
            self.assertIn("voidly.ai/pq-pro?utm_source=voidly-verify-cli", out)
            hint_lines = [
                ln
                for ln in out.splitlines()
                if ln.startswith("  ") and ("http" in ln or "classical-only X25519" in ln)
            ]
            self.assertEqual(len(hint_lines), 4)

            # --json must stay pure JSON with no hint.
            bufj = io.StringIO()
            with redirect_stdout(bufj):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com", "--json"]), 0)
            self.assertNotIn("pq-fix", bufj.getvalue())
            json.loads(bufj.getvalue())

            # Opt-out env silences it everywhere.
            with mock.patch.dict(os.environ, {CTA_OPT_OUT_ENV: "1"}):
                bufo = io.StringIO()
                with redirect_stdout(bufo):
                    self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com"]), 0)
                self.assertNotIn("pq-fix", bufo.getvalue())
        finally:
            cli.scan_hosts = orig

    def test_blindspot_precheck_prints_pilot_cta_and_exit_codes(self) -> None:
        from voidly_verify import cli

        orig = cli.scan_hosts
        try:
            # Classical-only host -> exit 1 + $99 pilot CTA with UTM.
            cli.scan_hosts = lambda *a, **k: self._pq_stub(1)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["blindspot", "--domain", "example.com"]), 1)
            out = buf.getvalue()
            self.assertIn("$99 Blindspot Pilot", out)
            self.assertIn("buy.stripe.com/9B66oGfoZaEs0tAg67gfu1h", out)
            self.assertIn("utm_campaign=blindspot_pilot_99", out)
            self.assertIn("hybrid PQ KEX (X25519MLKEM768): NO", out)

            # --json stays pure JSON with the verdict and pilot link.
            bufj = io.StringIO()
            with redirect_stdout(bufj):
                self.assertEqual(cli.main(["blindspot", "--domain", "example.com", "--json"]), 1)
            payload = json.loads(bufj.getvalue())
            self.assertEqual(payload["verdict"], "FAIL")
            self.assertEqual(payload["pilot_price_usd"], 99)
            self.assertIn("blindspot_pilot_99", payload["pilot_link"])

            # Hybrid PQ host -> exit 0.
            pq_stub = self._pq_stub(0)
            pq_stub["results"][0]["pq_kex"] = True
            pq_stub["results"][0]["group"] = "X25519MLKEM768"
            cli.scan_hosts = lambda *a, **k: pq_stub
            bufp = io.StringIO()
            with redirect_stdout(bufp):
                self.assertEqual(cli.main(["blindspot", "--domain", "example.com"]), 0)
            self.assertIn("hybrid PQ KEX (X25519MLKEM768): yes", bufp.getvalue())
        finally:
            cli.scan_hosts = orig

    def test_markdown_ticket_is_paste_ready_and_utm_tagged(self) -> None:
        from voidly_verify import cli

        orig = cli.scan_hosts
        cli.scan_hosts = lambda *a, **k: self._pq_stub(1)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com", "--markdown"]), 0)
            out = buf.getvalue()
            # Paste-ready GitHub issue: heading, dated measurement, host table, repro.
            self.assertIn("still classical-only", out)
            self.assertIn("2026-12-28T18:00:00Z", out)
            self.assertIn("| `example.com` | NO | `X25519` | `RSA-PSS` |", out)
            self.assertIn("pip install voidly-verify", out)
            self.assertIn("voidly-verify pq-tls --hosts example.com", out)
            self.assertIn("utm_campaign=voidly_verify_pqtls_ticket", out)
            # Opt-out silences the paid receipt line but keeps the scorecard link.
            with mock.patch.dict(os.environ, {CTA_OPT_OUT_ENV: "1"}):
                bufo = io.StringIO()
                with redirect_stdout(bufo):
                    self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com", "--markdown"]), 0)
                self.assertNotIn("pq-fix", bufo.getvalue())
                self.assertIn("pq-audit", bufo.getvalue())
            # --json still wins over --markdown.
            bufj = io.StringIO()
            with redirect_stdout(bufj):
                self.assertEqual(
                    cli.main(["pq-tls", "--hosts", "example.com", "--json", "--markdown"]), 0
                )
            self.assertEqual(json.loads(bufj.getvalue())["hosts_total"], 1)
        finally:
            cli.scan_hosts = orig

    def test_classical_hint_absent_when_no_classical_hosts(self) -> None:
        from voidly_verify import cli

        orig = cli.scan_hosts
        cli.scan_hosts = lambda *a, **k: self._pq_stub(0)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli.main(["pq-tls", "--hosts", "example.com"]), 0)
            self.assertNotIn("pq-fix", buf.getvalue())
        finally:
            cli.scan_hosts = orig


if __name__ == "__main__":
    unittest.main()


class AtlasCheckRiskTests(unittest.TestCase):
    def _report(self):
        return build_country_risk_report(
            "ru",
            censorship_index=SAMPLE_INDEX,
            dpi_catalog={"fingerprints": SAMPLE_DPI_FINGERPRINTS},
            evasion_country={
                "tools": [
                    {
                        "tool_name": "Generic commercial VPN bootstrap",
                        "tool_slug": "generic-vpn",
                        "verdict": "works",
                        "success_rate": 0.85,
                        "block_rate": 0.15,
                        "confidence_band": "high",
                        "sources": ["censoredplanet"],
                    },
                    {
                        "tool_name": "Lantern",
                        "tool_slug": "lantern",
                        "verdict": "blocked",
                        "success_rate": 0.0,
                        "block_rate": 1.0,
                        "confidence_band": "high",
                        "sources": ["ooni"],
                    },
                ]
            },
            network_depth={"countries": [{"country_code": "RU", "depth_band": "deep", "distinct_networks": 923}]},
            country_source="voidly-edge-trace",
        )

    def test_build_country_risk_report_projects_live_feeds(self) -> None:
        report = self._report()
        self.assertEqual(report["schema"], "voidly-country-risk/v1")
        self.assertEqual(report["country_code"], "RU")
        self.assertEqual(report["country_source"], "voidly-edge-trace")
        self.assertIn(report["risk_band"], {"free", "low", "medium", "high", "unmeasured"})
        self.assertTrue(report["censorship"]["measured"])
        self.assertEqual(report["signals"]["dpi_priors_documented"], 2)
        self.assertEqual(report["signals"]["circumvention_tools_measured"], 2)
        self.assertEqual(report["signals"]["circumvention_tools_blocked_or_mostly_blocked"], 1)
        self.assertEqual(report["signals"]["distinct_probe_networks"], 923)
        self.assertFalse(report["citation"]["signed_proof_included"])
        self.assertIn("/v1/atlas/evasion/RU", report["citation"]["api_urls"]["evasion_country"])

    def test_unmeasured_country_band(self) -> None:
        report = build_country_risk_report("ZZ", censorship_index=SAMPLE_INDEX)
        self.assertEqual(report["risk_band"], "unknown")
        self.assertFalse(report["censorship"]["measured"])

    def test_cli_atlas_check_risk_free_json_and_hint(self) -> None:
        from voidly_verify import cli as cli_mod

        class _StubClient:
            base_url = "https://api.voidly.ai"

            def __init__(self, *a, **k):
                pass

            def edge_country(self):
                return "RU"

            def censorship_index(self):
                return SAMPLE_INDEX

            def dpi_fingerprints(self):
                return {"fingerprints": SAMPLE_DPI_FINGERPRINTS}

            def network_depth(self):
                return {"countries": [{"country_code": "RU", "depth_band": "deep", "distinct_networks": 923}]}

            def evasion_country(self, cc):
                return {"tools": [{"tool_slug": "lantern", "tool_name": "Lantern", "verdict": "blocked", "success_rate": 0.0, "confidence_band": "high", "sources": ["ooni"]}]}

        orig = cli_mod.VoidlyClient
        cli_mod.VoidlyClient = _StubClient
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_mod.main(["atlas", "check", "--risk", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["country_code"], "RU")
            self.assertEqual(parsed["country_source"], "voidly-edge-trace")
            self.assertFalse(parsed["citation"]["signed_proof_included"])

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_mod.main(["atlas", "check", "--country", "ru"])
            self.assertEqual(rc2, 0)
            out = buf2.getvalue()
            self.assertIn(cli_mod.ATLAS_PROOF_HINT, out)
            # The 2026-12-30 snapshot is free: the tool points at the release and never sells that file.
            self.assertIn("releases/tag/atlas-snapshot-2026-12-30", out)
            self.assertNotIn("5kQ28q3GhbIw3FM079gfu0I", out)
            self.assertIn("Cite this free report", out)
        finally:
            cli_mod.VoidlyClient = orig


class PqHybridProofHintTests(unittest.TestCase):
    """0.2.20: PASS-moment monetization — signed proof when every host is hybrid."""

    def test_hybrid_proof_hint_fires_on_all_hybrid_and_guards(self) -> None:
        from voidly_verify import cli

        buf = io.StringIO()
        with redirect_stdout(buf):
            cli._print_pq_hybrid_proof_hint(
                {"pq_hybrid_ok": 3, "pq_hybrid_absent": 0, "pq_classical_only": 0}
            )
        out = buf.getvalue()
        self.assertIn("$29", out)
        self.assertIn("$99", out)
        self.assertIn("buy.stripe.com/9B6cN44Kl3c06RYbPRgfu0r", out)
        self.assertIn("buy.stripe.com/aFadR80u58wk5NUcTVgfu0l", out)
        self.assertIn("utm_source=voidly-verify-cli", out)

        # any classical-only host -> the FAIL hint owns the slot, not this one
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            cli._print_pq_hybrid_proof_hint({"pq_hybrid_ok": 2, "pq_hybrid_absent": 1})
        self.assertEqual(buf2.getvalue(), "")

        # nothing measured -> silent
        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            cli._print_pq_hybrid_proof_hint({"pq_hybrid_ok": 0, "pq_hybrid_absent": 0})
        self.assertEqual(buf3.getvalue(), "")
