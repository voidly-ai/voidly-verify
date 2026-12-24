"""Pre-Q-Day post-quantum TLS readiness probe (hybrid KEX measurement).

One narrow, reproducible question per host:
  Does the TLS 1.3 handshake negotiate a hybrid post-quantum key exchange
  group (X25519MLKEM768) when the client offers it first?

Method: `openssl s_client -tls1_3 -groups X25519MLKEM768:X25519`.

Honest limits (do not over-claim):
  - hybrid KEX only (ML-KEM-768 + X25519); the CertificateVerify signature and
    the WebPKI certificate chain remain classical today.
  - single vantage point, single point in time, no retries.
  - says nothing about VPN quality, operator intent, or traffic privacy.
"""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

SCHEMA = "voidly-pq-tls-readiness/v1"
PROBE_CMD = "openssl s_client -tls1_3 -groups X25519MLKEM768:X25519"
VANTAGE = "single host, single point in time"

# Curated, opinionated sample: big tech/cloud, dev/OSS/privacy, payments/finance,
# news/media, government/standards, network/DNS.
DEFAULT_HOSTS: tuple[str, ...] = (
    "google.com", "cloudflare.com", "apple.com", "microsoft.com", "amazon.com",
    "aws.amazon.com", "github.com", "gitlab.com", "x.com", "facebook.com",
    "instagram.com", "linkedin.com", "reddit.com", "wikipedia.org", "stackoverflow.com",
    "netflix.com", "spotify.com", "dropbox.com", "zoom.us", "slack.com",
    "discord.com", "chatgpt.com", "openai.com", "anthropic.com", "claude.ai",
    "huggingface.co", "vercel.com", "netlify.com", "digitalocean.com", "docker.com",
    "npmjs.com", "pypi.org", "python.org", "rust-lang.org", "kernel.org",
    "debian.org", "ubuntu.com", "mozilla.org", "signal.org", "proton.me",
    "protonvpn.com", "mullvad.net", "torproject.org", "brave.com", "duckduckgo.com",
    "paypal.com", "stripe.com", "shopify.com", "coinbase.com", "chase.com",
    "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com", "walmart.com",
    "target.com", "ebay.com", "airbnb.com", "booking.com", "uber.com",
    "nytimes.com", "wsj.com", "reuters.com", "bbc.com", "cnn.com",
    "theguardian.com", "washingtonpost.com", "forbes.com", "apnews.com", "bloomberg.com",
    "whitehouse.gov", "nist.gov", "cisa.gov", "nsa.gov", "gsa.gov",
    "irs.gov", "usps.com",
    "quad9.net", "1.1.1.1", "opendns.com", "letsencrypt.org", "digicert.com",
)

GROUP_RE = re.compile(r"(?:Negotiated TLS1\.3 group|Peer Temp Key):\s*([A-Za-z0-9_]+)")
SIG_RE = re.compile(r"Peer signature type:\s*([A-Za-z0-9_.\-]+)")
TLS_RE = re.compile(r"New,\s*(TLSv1\.[23])")

_ERROR_PATTERNS = (
    ("handshake failure", "handshake_failure"),
    ("alert", "tls_alert"),
    ("connection refused", "refused"),
    ("name or service not known", "dns"),
    ("wrong version number", "not_tls"),
)

HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")


def parse_handshake_output(output: str) -> dict[str, Any]:
    """Parse `openssl s_client` stdout+stderr into a small, PII-free record."""
    out = output or ""
    rec: dict[str, Any] = {
        "pq_kex": False,
        "group": None,
        "tls_version": None,
        "sig_alg": None,
        "error": None,
    }
    if out.startswith("__TIMEOUT__"):
        rec["error"] = "timeout"
        return rec
    if out.startswith("__ERR__"):
        rec["error"] = "probe_error"
        return rec
    m = GROUP_RE.search(out)
    if m:
        rec["group"] = m.group(1)
        rec["pq_kex"] = "MLKEM" in m.group(1).upper()
    tv = TLS_RE.search(out)
    if tv:
        rec["tls_version"] = tv.group(1)
    sm = SIG_RE.search(out)
    if sm:
        rec["sig_alg"] = sm.group(1)
    if not rec["group"]:
        low = out.lower()
        for needle, code in _ERROR_PATTERNS:
            if needle in low:
                rec["error"] = code
                break
        if not rec["error"] and not rec["tls_version"]:
            rec["error"] = "no_handshake"
    return rec


def openssl_version_tuple(binary: str) -> tuple[int, int, int] | None:
    """Return (major, minor, patch) for an OpenSSL binary, or None for LibreSSL/unknown."""
    try:
        proc = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=5)
    except Exception:
        return None
    m = re.match(r"^OpenSSL\s+(\d+)\.(\d+)\.(\d+)", (proc.stdout or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def supports_hybrid_pq(binary: str) -> bool:
    """X25519MLKEM768 requires OpenSSL >= 3.5 (LibreSSL reports all probes as errors)."""
    ver = openssl_version_tuple(binary)
    return bool(ver) and ver[:2] >= (3, 5)


def resolve_openssl(path: str | None = None) -> str:
    """Locate an OpenSSL >= 3.5 binary able to offer X25519MLKEM768."""
    candidates: list[str] = []
    if path:
        candidates.append(path)
    for name in ("openssl", "openssl3"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    candidates.extend(
        [
            "/usr/local/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
            "/opt/homebrew/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
        ]
    )
    seen: set[str] = set()
    for candidate in candidates:
        resolved = shutil.which(candidate) or (candidate if candidate and _is_executable(candidate) else None)
        if not resolved or resolved in seen:
            continue
        seen.add(resolved)
        if supports_hybrid_pq(resolved):
            return str(resolved)
        if path and candidate == path:
            ver = openssl_version_tuple(str(resolved))
            raise FileNotFoundError(
                f"{resolved} is not OpenSSL >= 3.5 (detected: {'OpenSSL ' + '.'.join(map(str, ver)) if ver else 'LibreSSL/unknown'}); "
                "X25519MLKEM768 is unsupported. Install OpenSSL >= 3.5 or pass --openssl <path>."
            )
    raise FileNotFoundError(
        "no OpenSSL >= 3.5 binary found (LibreSSL and older OpenSSL cannot offer X25519MLKEM768). "
        "Install e.g. `brew install openssl@3` and pass --openssl <path>."
    )


def _is_executable(path: str) -> bool:
    import os

    return os.path.isfile(path) and os.access(path, os.X_OK)


def probe_host(host: str, openssl: str, timeout: float = 9.0) -> dict[str, Any]:
    """Run one TLS 1.3 handshake offering the hybrid PQ group first."""
    args = [
        openssl, "s_client", "-connect", f"{host}:443", "-servername", host,
        "-groups", "X25519MLKEM768:X25519", "-tls1_3",
    ]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input="")
        out = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        out = "__TIMEOUT__"
    except Exception:  # pragma: no cover - defensive
        out = "__ERR__"
    rec = parse_handshake_output(out)
    return {"host": host, **rec}


def valid_hostname(host: str) -> bool:
    """Strict DNS hostname check: no empty labels, no label >63 chars, no edge hyphens."""
    if not HOSTNAME_RE.match(host):
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def clean_hosts(hosts: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in hosts:
        h = str(raw or "").strip().lower().rstrip(".")
        if not h or h in seen:
            continue
        if not valid_hostname(h):
            continue
        seen.add(h)
        out.append(h)
    return out


def scan_hosts(
    hosts: Sequence[str] | None = None,
    workers: int = 12,
    timeout: float = 9.0,
    openssl: str | None = None,
) -> dict[str, Any]:
    """Probe every host and return the full readiness payload."""
    targets = clean_hosts(hosts or DEFAULT_HOSTS)
    binary = resolve_openssl(openssl)
    started = time.time()
    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(workers))) as pool:
        for rec in pool.map(lambda h: probe_host(h, binary, timeout), targets):
            results.append(rec)
    results.sort(key=lambda r: (not r["pq_kex"], r["host"]))
    return {
        "schema": SCHEMA,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probe": PROBE_CMD,
        "vantage": VANTAGE,
        "hosts_total": len(results),
        "pq_hybrid_ok": sum(1 for r in results if r["pq_kex"]),
        "pq_hybrid_absent": sum(1 for r in results if not r["pq_kex"] and not r["error"]),
        "probe_errors": sum(1 for r in results if r["error"]),
        "duration_sec": round(time.time() - started, 1),
        "results": results,
    }
