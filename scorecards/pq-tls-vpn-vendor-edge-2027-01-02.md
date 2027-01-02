# VPN vendor public-edge PQ readiness — 2027-01-02

One TLS 1.3 handshake per hostname, single vantage point, 2027-01-02T09:58Z.
Tool: `voidly-verify` 1.1.0 (Node v24.15.0 / OpenSSL 3.5.5), hybrid-only offer `X25519MLKEM768:X25519`.

Reproduce any row:

```sh
curl -sS https://voidly.ai/voidly-verify.mjs | node --input-type=module - pq-tls <host> --json
```

## What this measures — and what it does not

- **Measures:** the public website/API edge of 26 VPN vendors — key exchange group, leaf certificate signature, cipher, issuer, days to expiry.
- **Does NOT measure:** the VPN tunnel cryptography, the account backend, the desktop/mobile apps, or any vendor's internal PKI. A vendor can run PQ tunnels and still serve a classical web edge; a classical web edge is where account passwords and billing traffic land.
- **A failed handshake is a refusal, not a verdict.** A TLS alert 40 or a timeout means the edge would not accept a hybrid-only ClientHello from this network.

## Headline numbers (26 hosts)

| Metric | Count |
|---|---|
| Hybrid KEX (`X25519MLKEM768`) | 22 |
| Classical-only (`X25519`) | 1 |
| No verdict (refused hybrid offer / timeout) | 3 |
| P-384 leaf signature | 9 of 22 hybrid |
| P-256 leaf signature | 5 of 22 hybrid |
| RSA leaf signature | 8 of 22 hybrid |
| Post-quantum signature (ML-DSA) | 0 of 26 |

Hybrid KEX is 95.7% of verdicts (22 of 23). The leaf signature is the lagging half: no CA issues post-quantum signatures at public-web scale in January 2027, so the curve choice (P-384 over P-256) is the only signature lever a vendor controls today.

## Leaderboard

### Classical-only — 1

| Vendor | Host | KEX | Leaf signature |
|---|---|---|---|
| Hotspot Shield (Aura) | www.hotspotshield.com | X25519 | RSA 2048 |

### No verdict — 3 (refusal is not proof)

| Vendor | Host | Result |
|---|---|---|
| AzireVPN | www.azirevpn.com | TLS alert 40 (protocol version) |
| PureVPN | www.purevpn.com | TLS alert 40 (protocol version) |
| Perfect Privacy | www.perfect-privacy.com | timeout |

### Hybrid KEX + P-384 leaf — 9

| Vendor | Host | Leaf signature | Cert expires in |
|---|---|---|---|
| Astrill | www.astrill.com | ecdsa_sha384 | 56 d |
| FastestVPN | www.fastestvpn.com | ecdsa_sha384 | 86 d |
| IPVanish | ipvanish.com | ecdsa_sha384 | 46 d |
| IVPN | www.ivpn.net | ecdsa_sha384 | 50 d |
| Mullvad | mullvad.net | ecdsa_sha384 | 71 d |
| OVPN | www.ovpn.com | ecdsa_sha384 | 67 d |
| StrongVPN | www.strongvpn.com | ecdsa_sha384 | 32 d |
| Voidly | voidly.ai | ecdsa_sha384 | 54 d |
| VyprVPN | www.vyprvpn.com | ecdsa_sha384 | 48 d |

### Hybrid KEX + P-256 leaf — 5

| Vendor | Host | Leaf signature | Cert expires in |
|---|---|---|---|
| PrivateVPN | www.privatevpn.com | ecdsa_sha256 | 34 d |
| Surfshark | surfshark.com | ecdsa_sha256 | 40 d |
| Voidly API edge | api.voidly.ai | ecdsa_sha256 | 65 d |
| Windscribe | windscribe.com | ecdsa_sha256 | 36 d |
| hide.me | hide.me | ecdsa_sha256 | 51 d |

### Hybrid KEX + RSA leaf — 8

| Vendor | Host | Leaf signature | Cert expires in |
|---|---|---|---|
| AirVPN | airvpn.org | rsa_sha256 | 24 d |
| CyberGhost | www.cyberghostvpn.com | rsa_sha256 | 5 d |
| ExpressVPN | expressvpn.com | rsa_sha256 | 56 d |
| NordVPN | nordvpn.com | rsa_sha256 | 123 d |
| Private Internet Access | www.privateinternetaccess.com | rsa_sha256 | 52 d |
| Proton VPN | protonvpn.com | rsa_sha256 | 70 d |
| Tailscale | tailscale.com | rsa_sha256 | 74 d |
| TunnelBear | tunnelbear.com | rsa_sha256 | 180 d |

## Voidly's own disclosed gap

`voidly.ai` signs with P-384 (`ecdsa_sha384`), but the API edge `api.voidly.ai` still signs with P-256 (`ecdsa_sha256`). Listed here rather than omitted — the same rule applies to us.

## Why P-384 and not P-256

The 2026-12-30 ODNI/ONCD/NSA/CISA/NIST joint statement flagged prime-field ECC curves other than P-384/P-521 for new national-security systems. Hybrid KEX protects the session key; the leaf signature protects the authentication of the endpoint. A P-256 leaf is not "broken" — it is the curve that statement moves away from, and certificate renewals are the cheapest place to switch.

## Related

- Full 401-host scorecard (2026-12-30): https://voidly.ai/pq-scorecard
- Free one-command audit: https://voidly.ai/pq-audit
- Third-party vendor check (one hostname, our vantage point): https://voidly.ai/pq-vendor-check
- Patch recipe: https://voidly.ai/pq-patch

Raw data: `pq-tls-vpn-vendor-edge-2027-01-02.json` in this directory.
