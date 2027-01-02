# `voidly-verify`

[![PyPI](https://img.shields.io/pypi/v/voidly-verify.svg)](https://pypi.org/project/voidly-verify/)
[![CI](https://github.com/voidly-ai/voidly-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/voidly-ai/voidly-verify/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**Zero-dependency Python CLI and library to verify Voidly's multi-source global censorship observatory (Voidly first-party & community probes corroborated with OONI, CensoredPlanet, and IODA), classify 14 DPI midboxes locally, check circumvention reachability, verify Sentinel HMAC webhooks, and audit VPN gateway health.**

No API key. No third-party packages. Pure Python 3.10+ standard library.

**Docs site:** <https://voidly-verify-docs.pages.dev/> — quick start, live sample output, and the free public data endpoints.

---

## Asked for post-quantum readiness evidence?

Run the free check first. No install, no account, no email:

```bash
curl -sS https://voidly.ai/voidly-verify.mjs | node --input-type=module - pq-tls yourdomain.com
```

Exit code `0` = a hybrid key exchange (`X25519MLKEM768`) negotiated. Exit code `2` = classical-only `X25519`. If your reviewer asked for a dated record, the paid rungs turn that same handshake into one:

- **$9 — instant dated receipt, no email (the one next step):** [pay $9, one click](https://buy.stripe.com/00wbJ02CdbIwgsy5rtgfu0z?utm_source=pypi&utm_medium=pypi_readme_direct&utm_campaign=one_ask_20270102) — Stripe Checkout, one-time, nothing renews. You land on [voidly.ai/pq-receipt](https://voidly.ai/pq-receipt?utm_source=pypi&utm_medium=pypi_readme&utm_campaign=one_ask_20270102), type your hostname, and the dated receipt renders in the page. No email address, no account, no 48-hour wait. Honest limit: it measures one TLS 1.3 handshake from one vantage point — a dated record, not a certification.

Honest limits on every rung: a dated measurement of the TLS 1.3 key exchange from one vantage point, not a certification and not a guarantee — and 0 of the 82 hosts in the public scorecard present a post-quantum certificate signature today.

Bigger scope, if the $9 receipt is not enough:
- **$29 — Shield Pass** (one hostname baseline, 48h): [pay $29, one click](https://buy.stripe.com/9B6cN44Kl3c06RYbPRgfu0r?utm_source=pypi&utm_medium=pypi_readme_direct&utm_campaign=one_ask_ladder_20270102) — one-time, nothing renews. What is in it: [voidly.ai/pq-fix](https://voidly.ai/pq-fix?utm_source=pypi&utm_medium=pypi_readme&utm_campaign=one_ask_ladder_20270102)
- **$99 — Fix Receipt** (dated before/after, 48h): [pay $99, one click](https://buy.stripe.com/aFadR80u58wk5NUcTVgfu0l?utm_source=pypi&utm_medium=pypi_readme_direct&utm_campaign=one_ask_ladder_20270102) — one-time, nothing renews.
- **$99 — Blindspot Pilot** (human-reviewed 1-page report, one domain/ASN, up to 5 hosts, emailed within 2 business days): [pay $99, one click](https://buy.stripe.com/9B66oGfoZaEs0tAg67gfu1h?utm_source=pypi&utm_medium=pypi_readme_direct&utm_campaign=blindspot_pilot_99) — checkout asks for the domain and that is the whole scope: no account, no newsletter, no list. Pre-check your first host free with `voidly-verify blindspot --domain yourdomain.com`; the paid report adds the remaining hosts and the prioritized fixes.
- **$299 — signed PQ Readiness Report** — 1–15 hostnames, written as the 7-field answer block a reviewer accepts, with a signed JSON receipt: [pay $299, one click](https://buy.stripe.com/9B64gyfoZ13Scci4npgfu0y?utm_source=pypi&utm_medium=pypi_readme_direct&utm_campaign=one_ask_ladder_20270102) — details at [voidly.ai/pq-report](https://voidly.ai/pq-report?utm_source=pypi&utm_medium=pypi_readme&utm_campaign=one_ask_ladder_20270102)

### Don't trust a vendor's own numbers? Fetch them twice.

```bash
pip install voidly-verify
voidly-verify skeptic
```

`skeptic` pulls three public Atlas feeds (`/v1/censorship-index`, `/v1/atlas/dpi-fingerprints`, `/v1/atlas/source-agreement`) **twice**, prints the sha256 of both fetches, and samples 3 falsifiable claims with a seed derived from the live data — so anyone running it at the same moment gets the same 3 records. Every claim prints its own `curl … | shasum -a 256` line you can run yourself.

Honest limit: two fetches from one vantage point is a reproducibility check, not a certification.


---

## Why this exists

Most VPNs and "internet freedom" dashboards ask you to trust marketing screenshots.

`voidly-verify` queries the public [Voidly Observatory API](https://voidly.ai/censorship-index) directly and gives security engineers, journalists, researchers, and AI agents **verifiable, reproducible terminal output** across four independent telemetry layers:

- **Voidly Probes (`voidly_probes`)** — Voidly's own first-party & community active measurement network (`2,433+` country-days, catching `1,900+` country-days where OONI did not fire)
- **Cross-Source Corroboration** — Voidly Probes corroborated with OONI, CensoredPlanet, and IODA (`54.4%` confirmed censorship corroboration across `20,497` country-days and `1,792` distinct ISP/ASN networks)
- **Voidly Global Censorship Index (`CC-BY-4.0`)** — 130 countries (`11.8M` rolling 7-day baseline measurements with per-country `ingestionAsOf` freshness clocks)
- **Live VPN Control-Plane Health** — 15 global Voidly Secure VPN regions with 15-second freshness verification

---

## Quick Start

Install from PyPI (zero dependencies, nothing else to set up):

```bash
pip install voidly-verify
voidly-verify audit
```

Run it without installing anything into your environment:

```bash
pipx run voidly-verify audit
```

Or pin the exact release straight from GitHub:

```bash
pip install --no-deps git+https://github.com/voidly-ai/voidly-verify.git
```

Prebuilt wheel / sdist are attached to every [Release](https://github.com/voidly-ai/voidly-verify/releases) for offline installs (`pip install --no-deps voidly_verify-0.2.7-py3-none-any.whl`).

Or run directly with zero installation:

```bash
git clone https://github.com/voidly-ai/voidly-verify.git
cd voidly-verify
PYTHONPATH=src python3 -m voidly_verify audit
```

---

## 8 Commands You Can Run Right Now

### 1. Full Live 8-Endpoint Observatory & Gateway Audit
Checks live worker health, Sentinel manifest, 15-region VPN control-plane freshness, 4-source corroboration (`voidly_probes` + OONI + CensoredPlanet + IODA), ISP/ASN network depth, Global Censorship Index partition invariants, DPI fingerprint regex validity, and evasion leaderboard schema in one command:

```bash
voidly-verify audit
```

### 2. Inspect Voidly First-Party Probes & 4-Source Corroboration
```bash
voidly-verify sources
voidly-verify sources --json
```
Shows per-source country-day detections (`voidly_probes`, `ooni`, `censoredplanet`, `ioda`), unique detections caught by Voidly's own probe network where OONI did not fire, multi-source corroboration rates, and distinct ISP/ASN network depth.

### 3. Inspect a Country's Live Censorship, Network Depth, DPI Midboxes & Evasion Telemetry
```bash
voidly-verify country RU
voidly-verify country CN --json
```

Combines:
- Rolling 7-day Empirical-Bayes censorship score, rank, blocked categories, and per-country `ingestionAsOf` freshness stamp
- Distinct ISP/ASN measurement depth (`923` networks in RU, `200` in IN, `63` in IR, `40` in CN, etc.)
- Publicly documented state & commercial DPI midboxes deployed in that country (with academic citations)
- Live 30-day circumvention tool reachability rates (`n_total_probes`, `confidence`, `verdict`)

### 4. Local Weighted DPI Midbox Classifier (Live or Offline)
List all 14 live state & commercial DPI rules (`Russia TSPU`, `China GFW`, `Iran ARIA DPI`, `Turkey BTK DPI`, `FortiGate`, `Netsweeper`, `Blue Coat / Symantec ProxySG`, `Cisco Web Security`, `Palo Alto Networks`, etc.) or score your own network blocking observation locally using Voidly's open rubric:

```bash
voidly-verify dpi
voidly-verify dpi --country RU --method tcp-reset --signal block --text x.com
```

Works **100% offline** too by passing `--catalog path/to/dpi-fingerprints.json`.

### 5. Circumvention Reachability Leaderboard
```bash
voidly-verify evasion --top 15
voidly-verify evasion --country RU
```

### 6. Live VPN Control-Plane Availability & Freshness
```bash
voidly-verify vpn
```
Verifies live region availability against the response's `observed_at` timestamp and `fresh_for_seconds` TTL. Exits non-zero on a stale feed, an `unavailable` status, or zero available regions; a `degraded` fleet passes with explicit warnings, and `--strict` restores the all-regions-available gate for clean CI/monitoring integration.

### 7. Cryptographic Sentinel HMAC Verification & Tamper-Evident Snapshots
Verify raw webhook POST bodies against `X-Voidly-Signature: sha256=<hex>` in constant time (`hmac.compare_digest`):

```bash
export VOIDLY_HMAC_SECRET="your-subscriber-secret"
voidly-verify hmac --payload alert.json --signature "sha256=..."
```

Archive a tamper-evident canonical SHA-256 snapshot of the observatory today and diff it cleanly tomorrow:

```bash
voidly-verify snapshot -o day1.json
# later...
voidly-verify snapshot -o day2.json
voidly-verify diff day1.json day2.json
```

#### Pre-Q-Day Scorecard — 2026-12-30 (live measurement, 82 hosts)

**68 of 82** of the most-visited public hosts negotiated hybrid post-quantum key exchange (`X25519MLKEM768`). **9 still answered classical-only (`X25519`):** `amazon.com`, `bloomberg.com`, `github.com`, `gsa.gov`, `kernel.org`, `netflix.com`, `quad9.net`, `reuters.com`, `ubuntu.com`. 5 hosts (`citi.com`, `forbes.com`, `irs.gov`, `opendns.com`, `usps.com`) returned a TLS alert/handshake failure to this probe and are counted as errors, not as classical-only. Voidly's own surfaces (`voidly.ai`, `api.voidly.ai`, `morvs.ai`) all negotiated `X25519MLKEM768`.

Full table + reproducible command: [`scorecards/pq-tls-scorecard-2026-12-30.md`](./scorecards/pq-tls-scorecard-2026-12-30.md) · raw data [`scorecards/pq-tls-scorecard-2026-12-30.json`](./scorecards/pq-tls-scorecard-2026-12-30.json). Same honest limits as `pq-tls`: hybrid **key exchange** only, single vantage point, single point in time.

### 8. Post-Quantum TLS 1.3 Key-Exchange Readiness (`pq-tls`)
Measures whether public TLS endpoints actually negotiate a **hybrid post-quantum key exchange** (`X25519MLKEM768`) today, using a real TLS handshake via a local **OpenSSL >= 3.5** binary (auto-detected; LibreSSL is skipped because it cannot offer the hybrid group).

```bash
# Built-in 82-host sample (banks, government, news, cloud, crypto)
voidly-verify pq-tls

# Your own asset inventory
voidly-verify pq-tls --hosts voidly.ai,api.voidly.ai,github.com

# Hostname list file ('#' comments allowed), machine-readable output, CI gate
voidly-verify pq-tls --hosts-file hosts.txt -o pq-readiness.json --fail-on-classical
```

Sample output:

```
Voidly Pre-Q-Day PQ TLS Readiness (hybrid KEX: X25519MLKEM768 + X25519)
  scanned_at: 2026-12-24T17:00:00Z  hosts: 1  duration: 0.1s
  hybrid PQ negotiated: 0  classical-only: 1  probe errors: 0
------------------------------------------------------------------------------
  HOST                         PQ KEX  GROUP                SIG
  example.com                  no      X25519               RSA-PSS
------------------------------------------------------------------------------
  Limit: hybrid KEX only; CertificateVerify signatures and WebPKI chains are still classical.
  Single vantage point, single point in time.

  One or more hosts above still answer classical-only X25519 (no ML-KEM hybrid KEX).
  Free instant self-serve audit for any host, no email: https://voidly.ai/pq-audit?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical
  Free 7-command patch recipe and the dated gap list, no email: https://voidly.ai/pq-patch?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical
  Free worked example, no email: https://voidly.ai/pq-fix/sample?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical
  Instant dated receipt for one hostname, no email ($9 one-time, renders the second you pay): https://voidly.ai/pq-receipt?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_receipt
  Not shipping the fix yet? Dated one-hostname baseline + before/after, Shield Pass ($29 one-time, 48h): https://voidly.ai/pq-fix?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=shield29#shield
  Dated before/after record for one hostname ($99 one-time, nothing renews): https://voidly.ai/pq-fix?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=voidly_verify_pqtls_classical
```

The hint block at the bottom only appears when at least one host came back classical-only (`pq_hybrid_absent > 0`), and — unlike the pricing footer — it still prints when stdout is piped into CI logs, because that is where a `--fail-on-classical` failure actually gets read. Suppressed by `--json` and by `VOIDLY_VERIFY_NO_CTA=1`.

Honest limits, printed by the tool itself:
- This checks the **TLS key exchange (KEX) only**. `CertificateVerify` signatures and WebPKI certificate chains remain classical in nearly all deployments.
- Results are a **single vantage point, single point in time** — no CDN edge, ASN, or geographic sweep.
- A `no` means *this OpenSSL build from this network* did not negotiate a hybrid group; probe errors are reported separately from classical-only hosts (`probe_errors` vs `pq_hybrid_absent`).

Options: `--workers` (default 12), `--probe-timeout` (default 9s), `--openssl` (pin an explicit binary), `--fail-on-classical` (exit 1 if any host negotiated classical-only KEX), `-o/--output` (write full JSON).

If your hosts came back `no`, there are two things you can do next, both optional.

- **Re-check one host instantly (free, no email):** [voidly.ai/pq-audit](https://voidly.ai/pq-audit?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_pqtls) runs the same probe server-side, prints the negotiated group and the exact OpenSSL command to reproduce it, and returns an exit-code verdict you can paste into a ticket.
- **Only after a `classical-only` result — the $1 Proof Month:** [voidly.ai/pq-pro](https://voidly.ai/pq-pro?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_proofmonth) is a one-time $1, 30 days of the Voidly VPN 1.20.0 desktop build (macOS or Windows) — triple-hybrid key exchange (X25519 + ML-KEM-1024 + Classic McEliece), Strict PQ mode, 2-hop nested routing — plus a re-test of the host you just scanned. One device, nothing auto-renews, same exit fleet as Free (no priority lane), cancel anytime from the Stripe Billing Portal. It buys you the client and a dated re-measure; it does not change your own server's TLS config — that is the patch recipe below.
- **Ask the vendor (free):** [voidly.ai/pq-ask.txt](https://voidly.ai/pq-ask.txt?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_pqtls) is a plain-text email you can send as-is. It asks three questions — does the edge negotiate `X25519MLKEM768` on TLS 1.3 by default, since when, and if not, what is the target date — and includes the one-line OpenSSL check. No Voidly pitch in the body.
- **Get a written scan ($49):** [Pre-Q-Day TLS Readiness Brief](https://voidly.ai/pq-brief?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_pqtls) — send up to 10 public hostnames, get a two-page PDF within 48 hours with per-host handshake evidence and a 90-day checklist for whoever runs your edge. One-time Stripe charge, no account.
- **Watch one hostname ($19/year, cancel anytime):** [Renewal Watch](https://buy.stripe.com/cNifZg1y927W5NU6vxgfu0H?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_renewal_watch19) re-scans **one** hostname monthly and emails you the day it flips to hybrid `X25519MLKEM768` — plus the exact config line 14 days before its certificate expires. Enter the hostname at checkout; no account to create.
- **Keep the answer current ($19/month):** [PQ Watch](https://voidly.ai/pq-ask?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_pqtls) re-runs the same handshakes on the first of each month and emails you what flipped — which endpoints moved to `X25519MLKEM768`, which still answer `X25519`. The $49 brief is included in month one. Cancel anytime, no account to close.
- **Signed, dated snapshot of the Atlas censorship evidence (free):** the [2026-12-30 Atlas observatory snapshot](https://github.com/voidly-ai/voidly-verify/releases/tag/atlas-snapshot-2026-12-30) covers 130 countries and 11,432,222 OONI measurements in the rolling 7-day window, with 14 DPI fingerprints and per-section SHA-256 receipts, sealed with an Ed25519 signature from key `voidly-atlas-ed25519-2026-12` (pubkey `4f5f5c72f92fd768…`). The snapshot, its manifest and the offline verifier are all attached to the release. It is a signed measurement record, not a legal certification or audit opinion, and it is for internal review: the manifest has the terms. Need a newer date? Write to support@voidly.ai for a quote. Plain-language page: [voidly.ai/atlas-snapshot](https://voidly.ai/atlas-snapshot).
- **Already shipped the fix and need a dated *after* ($99, one-time):** [Voidly Fix Receipt](https://voidly.ai/pq-fix?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_fixreceipt) re-measures **one** hostname with the same TLS 1.3 handshake and returns a dated before/after record — negotiated group (`X25519MLKEM768` vs `X25519`), TLS version, certificate signature algorithm, and the exact command to re-run both rows yourself. Read the whole thing free, rendered in full for `cloudflare.com` and `github.com`, at [voidly.ai/pq-fix/sample](https://voidly.ai/pq-fix/sample?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_fixreceipt) — no email, no payment. One-time, nothing renews, fulfilled within 48 hours of the hostname arriving. It is a dated measurement, not an audit or a compliance certificate: if your host still answers `X25519`, the receipt says exactly that.

Prefer to wire it into CI? The same probe ships as a GitHub Action: `uses: voidly-ai/pq-tls-check-action@v1` ([source](https://github.com/voidly-ai/pq-tls-check-action)).
- **See it live (free):** [voidly.ai/pq-audit](https://voidly.ai/pq-audit?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_audit) is a free, no-email self-serve PQ audit — paste a hostname (or open `/pq-audit/<host>`) and it runs the same TLS 1.3 handshake, shows the negotiated group, and prints the exact command plus exit-code verdict to reproduce it. No account, no payment.
- **See it live (free):** [voidly.ai/pq-scorecard](https://voidly.ai/pq-scorecard?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_scorecard) runs the same handshake against 82 public hosts and publishes the dated breakdown: 68 negotiate hybrid `X25519MLKEM768`, 9 still answer classical-only, 5 are unreachable from the probe, and 0 present a post-quantum signature. A host that negotiates hybrid can take the dataset-bound badge (`badge.svg?host=yourhost.com`); hosts outside the scan get a grey "not in scan" state, so the badge only renders for a real result.
- **Independent second dataset (free):** [50 domains from top privacy, VPN and crypto repos on GitHub](https://gist.github.com/EmperorMew/d484482645ec982f9c2a90a49d775ca1?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_repo50) — one TLS 1.3 handshake each, published with the date and the one-line command to reproduce any row. Result as of 2027-01-01: **46 hybrid, 3 classical-only** (`easytier.cn`, `tengine.taobao.org`, `halfrost.com`), **0 post-quantum certificate signatures**. Same limit as every row here: hybrid *key exchange* is not authentication.

### Free pages for the gap `pq-tls` just found (no email, no signup)

- **The dated gap list:** [voidly.ai/pq-gaps](https://voidly.ai/pq-gaps?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_ladder) — every measured endpoint that still answers classical-only, by name, with the certificate signature it actually presented.
- **The 7-command patch recipe:** [voidly.ai/pq-patch](https://voidly.ai/pq-patch?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_ladder) — baseline row, OpenSSL check, the one config line, the reload, and the dated after-row that proves it. Copy it, run it, keep the output.
- **When the certificate renews:** [voidly.ai/pq-expiry](https://voidly.ai/pq-expiry?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_ladder) — expiry dates for the classical-only endpoints; a renewal is the cheapest moment to add a hybrid group in the same config push.
- **Instant, $9, no email:** [voidly.ai/pq-receipt](https://voidly.ai/pq-receipt?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_receipt9) — type a hostname, pay $9, and the dated receipt renders in the same page the second you pay. No email address, no account, no 48-hour wait. It states the exact change to make on your TLS terminator (nginx, HAProxy, Envoy, Caddy, Cloudflare), the one command that turns it into a dated after, and what it does **not** claim (session key only, one vantage point, not a certification).
- **If you'd rather have it dated for you:** [Shield Pass, $29 one-time](https://voidly.ai/shield-pass?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_ladder) (one hostname baseline, 48h) or the [signed PQ Readiness Report, $299 one-time](https://voidly.ai/pq-report?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify_ladder) (1–15 hostnames, written as the 7-field answer block a reviewer accepts). Both are dated measurements of scanner output — not certifications and not a guarantee of security.

### Free one-domain gap scan: `voidly-verify gap-scan --domain yourcompany.com` (0.2.31)

Probes the apex plus nine common subhosts (`www`, `api`, `app`, `auth`, `mail`, `vpn`, `cdn`, `edge`, `portal`) with an OpenSSL >= 3.5 handshake each and prints one of three verdicts per host: **PASS** (hybrid PQ KEX negotiated), **GAP** (classical-only), or **INSUFFICIENT EVIDENCE** (no answer — a refusal is not a verdict). No email, no account, no signup.

```bash
pip install -U voidly-verify
voidly-verify gap-scan --domain yourcompany.com
voidly-verify gap-scan --domain yourcompany.com --json > gap-scan.json
```

The report ends with the paid ladder (the $1/month Voidly VPN Pro link, the $9 instant receipt, the $19/month PQ Watch, the $99 Blindspot Pilot, the $299 signed report) — each printed with its own UTM campaign so a click is attributable without any tracking cookie on the visitor.


---

## Python Library API

```python
from voidly_verify import (
    VoidlyClient,
    score_dpi_observation,
    verify_sentinel_signature,
    verify_source_agreement,
)

client = VoidlyClient()
sources = verify_source_agreement(client.source_agreement())
print(sources.summary)

catalog = client.dpi_fingerprints()
match = score_dpi_observation(
    catalog["fingerprints"],
    country="RU",
    blocking_method="tcp-reset",
    signal_type="block",
    text="x.com",
)
print(match["winner"]["vendor"], match["winner"]["score"])

# Post-quantum TLS readiness (same engine as the pq-tls CLI)
from voidly_verify import scan_hosts, clean_hosts

payload = scan_hosts(clean_hosts(["voidly.ai", "cloudflare.com"]), workers=4)
print(payload["pq_hybrid_ok"], payload["pq_hybrid_absent"], payload["probe_errors"])
for row in payload["results"]:
    print(row["host"], row["group"], row["sig_alg"], row["pq_kex"])
```

---

## Honest Measurement Discipline

`voidly-verify` deliberately preserves Voidly's measurement caveats rather than hiding them:
- **Source separation is explicit:** Voidly Observatory fuses Voidly's own first-party & community probes (`voidly_probes`) with OONI, CensoredPlanet, and IODA across `/v1/atlas/source-agreement`, `/v1/atlas/evasion/*`, and `/v1/measurement/network-depth`, while `/v1/censorship-index` explicitly documents its rolling 7-day OONI baseline.
- **Per-country `ingestionAsOf`** is an ingestion timestamp, not proof of real-time observation across every ASN.
- **`unmeasured` is NOT `free`.** Countries with zero measurements are partitioned separately.
- **Synthetic probes can differ from real user traffic.** DPI midboxes can allow measurement probes while throttling or blocking real clients.
- **DPI priors are probabilistic signals**, not courtroom proof of a specific ISP appliance without packet-level confirmation.

---

## Pricing Footer Line

Human-readable output (`audit`, `sources`, `country`, `dpi`, `evasion`, `vpn`) ends with one quiet footer line pointing to [Voidly plans](https://voidly.ai/pricing?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify#vpn). It is deliberately **never** printed where it could corrupt machine output:

- skipped for `--json` on every command;
- skipped whenever stdout is not an interactive terminal (pipes, CI logs, cron mail);
- skipped for the offline verification commands (`hmac`, `snapshot`, `diff`), so CI gates stay clean;
- opt out everywhere with `VOIDLY_VERIFY_NO_CTA=1`.

```bash
VOIDLY_VERIFY_NO_CTA=1 voidly-verify country RU
```

---

## Testing

```bash
python3 -W error -m unittest discover -s tests -v
```

All unit tests run 100% offline with zero network calls and strict warning checks.

---

## Powered by Voidly Observatory

- **Live Global Censorship Index:** [voidly.ai/censorship-index](https://voidly.ai/censorship-index)
- **Voidly Secure VPN (15 global regions, post-quantum-ready):** [voidly.ai/pricing](https://voidly.ai/pricing?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify#vpn)
- **License:** MIT

## Free country risk check (`voidly-verify atlas check --risk`)

One command prints your country's live Atlas signals as free, cite-able JSON — no email, no account:

```bash
pip install -U voidly-verify
voidly-verify atlas check --risk               # country auto-detected from the Voidly edge trace
voidly-verify atlas check --country RU --json  # explicit country, raw JSON for citations
```

The output is the raw observatory data — Censorship Index rank/score/level, blocked categories, documented DPI priors, 30-day circumvention reachability — plus the API URLs, `dataset_version` and `generated_at_utc` you need to cite it. It is unsigned live data; the dated, signed record below is free too.

- **Free signed snapshot + offline verifier:** [atlas-snapshot-2026-12-30](https://github.com/voidly-ai/voidly-verify/releases/tag/atlas-snapshot-2026-12-30) — 130 countries, 11,432,222 OONI measurements, per-section SHA-256 receipts and an Ed25519 signature. Run `python3 verify_snapshot_signature.py` to check it yourself. Need a newer date? Write to support@voidly.ai for a quote.
- **Watch one hostname instead ($19/yr):** [Renewal Watch](https://buy.stripe.com/cNifZg1y927W5NU6vxgfu0H?utm_source=voidly-verify-cli&utm_medium=cli&utm_campaign=atlas_check_risk) — monthly re-scan, email the day it flips to hybrid PQ.
