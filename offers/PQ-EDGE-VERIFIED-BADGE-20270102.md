# Voidly PQ Edge Verified — vendor badge + monthly re-scan (2027-01-02)

**Status:** LIVE Stripe offer (reversible), zero-spend, no frontend edits (frontend owned by Claude Code session `24e6a70e-e517-4d91-bd43-aa7c97ec38df`).

## Buyer psychology wedge
Public ranking + loss aversion, no consumer trust gap. We published the 2027-01-02 vendor public-edge scan
(`voidly-ai/voidly-verify` `scorecards/pq-tls-vpn-vendor-edge-2027-01-02.json`, commit `6be2065`):
26 hosts — 22 hybrid KEX, 1 classical-only (`www.hotspotshield.com`), 3 no verdict, **0 post-quantum leaf signatures**,
9 P-384, 5 P-256, 8 RSA. A named vendor sitting in the lagging column of a public leaderboard has a concrete
reason to pay to move — and to keep the receipt. We sell the **verified badge + continuous re-scan**, never the raw scan.

## Stripe (AI Analytics LLC, created 2027-01-02T~11:0xZ)
- Product: `prod_VvGZUerz9bOMQv` — "Voidly PQ Edge Verified (annual badge + monthly re-scan)"
- Price: `price_1UtQ2NAeMXxhZbx2fJRThTpp` — **$499/yr** (unit_amount 49900, interval year)
- Payment link: `plink_1UtQ2OAeMXxhZbx2LrEvkdFq` → **https://buy.stripe.com/4gM00iekV27W2BIaLNgfu1m**
  (success_url `https://voidly.ai/pq-edge?verified=1`)
- Reversible: `node scripts/fluffy-stripe.mjs --account ai_analytics --update-payment-link --id plink_1UtQ2OAeMXxhZbx2LrEvkdFq --active false`

## What is free vs paid (anti-leak gate)
- FREE (already published, raw data): one-handshake public-edge row in the leaderboard JSON/MD + `voidly-verify pq-tls <host>`.
- PAID ($499/yr): "PQ Edge Verified" badge (only issued when the scan result actually holds), monthly re-scan of
  apex + up to 10 subdomains, signed verification receipt JSON, and a remediation checklist.
- Truth rail: public website/API edge only, NOT the tunnel; a refused handshake is a refusal, not a verdict;
  badge is withheld if the result regresses. No "no logs" wording.

## Monetization gate
`fluffy-monetization-gate.mjs --company voidly --offer-type saas --price 499 --units 1 --unit-label vendor --buyer-job-value 18000`
→ **PASS, score 90** (warning MISSING_DIRECT_CHECKOUT_CTA resolved by adding the payment link URL above).

## Target list (laggards first, 1:1 only — no blast)
- **Tier 1 — classical-only KEX:** Hotspot Shield (Aura) — `www.hotspotshield.com`, X25519, RSA leaf.
- **Tier 2 — refused hybrid offer / no verdict (a refusal, not a verdict):** AzireVPN, PureVPN, Perfect Privacy.
- **Tier 3 — hybrid KEX, RSA leaf (8):** AirVPN, CyberGhost, ExpressVPN, NordVPN, Private Internet Access, Proton VPN, Tailscale, TunnelBear.
- **Tier 4 — hybrid KEX, P-256 leaf (5):** PrivateVPN, Surfshark, Windscribe, hide.me.
- Disclosure: our own `api.voidly.ai` edge is P-256 and is published in the same table — never hidden.

## Outreach copy (v2 — GATED: fluffy-human-voice-check --channel email --company voidly → VERDICT PASS, SCORE 100, 0 issues)

Subject: 0 of 26 VPN vendors sign with a post-quantum leaf

We scanned 26 VPN vendor public edges on 2027-01-02 with the open voidly-verify tool. 22 negotiate X25519MLKEM768. Zero of 26 present a post-quantum leaf signature, and your edge is one of them: hybrid KEX, then an RSA or P-256 certificate.

That is the half a security reviewer checks second.

Voidly PQ Edge Verified is $499/yr: monthly re-scan of your apex and up to 10 subdomains, and a published badge plus signed receipt JSON only while the result holds. If it regresses, the badge comes off. https://buy.stripe.com/4gM00iekV27W2BIaLNgfu1m

Would it be unreasonable to send you the raw row first? Reply and I will.
— Voidly (AI Analytics LLC), support@voidly.ai
