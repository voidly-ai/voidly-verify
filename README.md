# `voidly-verify`

[![CI](https://github.com/EmperorMew/voidly-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/EmperorMew/voidly-verify/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**Zero-dependency Python CLI and library to verify live global internet censorship data, classify DPI midboxes locally, check circumvention reachability, verify Sentinel webhook signatures, and audit VPN gateway health.**

No API key. No third-party packages. Pure Python 3.10+ standard library.

---

## Why this exists

Most VPN and "internet freedom" tools ask you to trust marketing claims and screenshots.

`voidly-verify` talks directly to the open, public [Voidly Observatory API](https://voidly.ai/censorship-index) (`CC-BY-4.0` rolling 7-day OONI measurements across 130 countries, 14 peer-reviewed DPI vendor fingerprints, 30-day circumvention probe leaderboards, and live 15-second VPN control-plane health) and gives security engineers, journalists, researchers, and AI agents **verifiable, reproducible terminal output** — including honest caveats and per-country freshness clocks.

---

## Quick Start

```bash
git clone https://github.com/EmperorMew/voidly-verify.git
cd voidly-verify
pip install --no-deps -e .
```

Or run directly with zero installation:

```bash
PYTHONPATH=src python3 -m voidly_verify audit
```

---

## 6 Real Commands You Can Run Right Now

### 1. Full Live Observatory & Gateway Audit
Checks live worker health, Sentinel manifest, 15-region VPN control-plane freshness, Global Censorship Index partition invariants, DPI fingerprint regex validity, and evasion leaderboard schema in one command:

```bash
voidly-verify audit
```

### 2. Inspect a Country's Live Censorship, DPI Midboxes & Circumvention Telemetry
```bash
voidly-verify country RU
voidly-verify country CN --json
```

Combines:
- Rolling 7-day Empirical-Bayes censorship score, rank, blocked categories, and per-country `ingestionAsOf` freshness stamp
- Publicly documented state & commercial DPI midboxes deployed in that country (with academic citations)
- Live 30-day circumvention tool reachability rates (`n_total_probes`, `confidence`, `verdict`)

### 3. Local Weighted DPI Midbox Classifier
List all 14 live state & commercial DPI rules (`Russia TSPU`, `China GFW`, `Iran ARIA DPI`, `Turkey BTK DPI`, `FortiGate`, `Netsweeper`, `Blue Coat / Symantec ProxySG`, `Cisco Web Security`, `Palo Alto Networks`, etc.) or score your own network blocking observation locally using Voidly's open rubric:

```bash
voidly-verify dpi
voidly-verify dpi --country RU --method tcp-reset --signal block --text x.com
```

Works **100% offline** too by passing `--catalog path/to/dpi-fingerprints.json`.

### 4. Circumvention Reachability Leaderboard
```bash
voidly-verify evasion --top 15
voidly-verify evasion --country RU
```

### 5. Live VPN Control-Plane Availability & Freshness
```bash
voidly-verify vpn
```
Verifies live region availability against the response's `observed_at` timestamp and `fresh_for_seconds` TTL (exits non-zero on degraded or stale feeds for clean CI/monitoring integration).

### 6. Cryptographic Sentinel HMAC Verification & Tamper-Evident Snapshots
Verify raw webhook POST bodies against `X-Voidly-Signature: sha256=<hex>` in constant time (`hmac.compare_digest`):

```bash
export VOIDLY_HMAC_SECRET="your-subscriber-secret"
voidly-verify hmac --payload alert.json --signature "sha256=..."
```

Archive a tamper-evident canonical SHA-256 snapshot of the global internet today and diff it cleanly tomorrow:

```bash
voidly-verify snapshot -o day1.json
# later...
voidly-verify snapshot -o day2.json
voidly-verify diff day1.json day2.json
```

---

## Python Library API

```python
from voidly_verify import (
    VoidlyClient,
    score_dpi_observation,
    verify_sentinel_signature,
    verify_vpn_availability,
)

client = VoidlyClient()
catalog = client.dpi_fingerprints()
match = score_dpi_observation(
    catalog["fingerprints"],
    country="RU",
    blocking_method="tcp-reset",
    signal_type="block",
    text="x.com",
)
print(match["winner"]["vendor"], match["winner"]["score"])
```

---

## Honest Measurement Discipline

`voidly-verify` deliberately preserves Voidly's measurement caveats rather than hiding them:
- **Per-country `ingestionAsOf`** is an ingestion timestamp, not proof of real-time observation across every ASN.
- **`unmeasured` is NOT `free`.** Countries with zero OONI measurements are partitioned separately.
- **Synthetic probes can differ from real user traffic.** DPI midboxes can allow measurement probes while throttling or blocking real clients, and domain-fronting tools can be underestimated by static bootstrap checks.
- **DPI priors are probabilistic signals**, not courtroom proof of a specific ISP appliance without packet-level confirmation.

---

## Testing

```bash
python3 -W error -m unittest discover -s tests -v
```

All unit tests run 100% offline with zero network calls and strict warning checks.

---

## Built with Open Telemetry from Voidly

- **Live Global Censorship Index:** [voidly.ai/censorship-index](https://voidly.ai/censorship-index)
- **Voidly Secure VPN (15 global regions, post-quantum-ready):** [voidly.ai/pricing](https://voidly.ai/pricing?utm_source=github&utm_medium=oss&utm_campaign=voidly_verify#vpn)
- **License:** MIT
