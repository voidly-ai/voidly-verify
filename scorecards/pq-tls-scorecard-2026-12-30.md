# Pre-Q-Day PQ TLS Readiness Scorecard — 2026-12-30

**Measured:** 2026-12-30T20:42:19Z · **Method:** `openssl s_client -tls1_3 -groups X25519MLKEM768:X25519` · **Vantage:** single host, single point in time · **Duration:** 2.3s

## Headline: 68 of 82 hosts negotiated hybrid post-quantum key exchange (`X25519MLKEM768`)

- **Hybrid PQ negotiated:** 68
- **Classical-only (`X25519` fallback):** 9
- **Probe errors (no reading):** 5 — `citi.com`, `forbes.com`, `irs.gov`, `opendns.com`, `usps.com`

## Still classical-only (no hybrid KEX offered)

| Host | Group | TLS | Certificate signature |
|---|---|---|---|
| `amazon.com` | X25519 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `bloomberg.com` | X25519 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `github.com` | X25519 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `gsa.gov` | X25519 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `kernel.org` | X25519 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `netflix.com` | X25519 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `quad9.net` | X25519 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `reuters.com` | X25519 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `ubuntu.com` | X25519 | TLSv1.3 | rsa_pss_rsae_sha256 |

## Hybrid PQ negotiated

| Host | Group | TLS | Certificate signature |
|---|---|---|---|
| `1.1.1.1` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp384r1_sha384 |
| `airbnb.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `anthropic.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `apnews.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp384r1_sha384 |
| `apple.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `aws.amazon.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `bankofamerica.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp384r1_sha384 |
| `bbc.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `booking.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `brave.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `capitalone.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `chase.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `chatgpt.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `cisa.gov` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `claude.ai` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `cloudflare.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `cnn.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp384r1_sha384 |
| `coinbase.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `debian.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `digicert.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `digitalocean.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `discord.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `docker.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `dropbox.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `duckduckgo.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `ebay.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `facebook.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `gitlab.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `google.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `huggingface.co` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `instagram.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `letsencrypt.org` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `linkedin.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `microsoft.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `mozilla.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `mullvad.net` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `netlify.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `nist.gov` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `npmjs.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `nsa.gov` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `nytimes.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `openai.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `paypal.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `proton.me` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `protonvpn.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `pypi.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `python.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `reddit.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `rust-lang.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `shopify.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `signal.org` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `slack.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `spotify.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `stackoverflow.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp384r1_sha384 |
| `stripe.com` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `target.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `theguardian.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `torproject.org` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `uber.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `vercel.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `walmart.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `washingtonpost.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `wellsfargo.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `whitehouse.gov` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `wikipedia.org` | X25519MLKEM768 | TLSv1.3 | ecdsa_secp256r1_sha256 |
| `wsj.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `x.com` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |
| `zoom.us` | X25519MLKEM768 | TLSv1.3 | rsa_pss_rsae_sha256 |

## Reproduce it yourself (zero install, ~3 seconds)

```
uvx voidly-verify pq-tls --openssl $(command -v openssl) --hosts github.com,amazon.com,your-domain.com
```

## Honest limits

- Hybrid **key exchange** only (`ML-KEM-768 + X25519`). Certificate chains and `CertificateVerify` signatures remain classical in WebPKI today.
- Single vantage point, single point in time, no retries; 5 hosts returned a TLS alert/handshake failure to this probe and are counted as **errors**, not as classical-only.
- A reading of `yes` says what the server negotiated with this client offering `X25519MLKEM768` first. It says nothing about traffic privacy, VPN quality, or operator intent.

## Your domain is on the classical-only side?

- Free worked example, no email: https://voidly.ai/pq-fix/sample?utm_source=scorecard&utm_medium=github&utm_campaign=pqtls_scorecard_20261230
- Shield Pass ($29 one-time, 48h fix plan + dated before/after): https://voidly.ai/pq-fix?utm_source=scorecard&utm_medium=github&utm_campaign=pqtls_scorecard_20261230#shield
- Renewal Watch ($19/yr, one hostname re-scanned monthly): https://buy.stripe.com/cNifZg1y927W5NU6vxgfu0H?utm_source=scorecard&utm_medium=github&utm_campaign=pqtls_scorecard_20261230

Machine-readable data: [`pq-tls-scorecard-2026-12-30.json`](./pq-tls-scorecard-2026-12-30.json) · Generated by `voidly-verify pq-tls` (v0.2.16).
