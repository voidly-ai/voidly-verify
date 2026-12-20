"""Local weighted DPI midbox fingerprint matcher aligned with Voidly's open rubric."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class DPIMatch:
    """Single scored DPI vendor fingerprint candidate."""

    vendor: str
    vendor_slug: str
    category: str
    score: float
    confidence_floor: float
    matched: bool
    hits: dict[str, float] = field(default_factory=dict)
    public_source: str = ""
    what_it_is: str = ""

    def specificity_rank(self) -> tuple[int, int, int]:
        """Tie-break priority per Voidly spec: regex > blocking_method > country_prior."""
        return (
            1 if "regex_hit" in self.hits else 0,
            1 if "blocking_method_hit" in self.hits else 0,
            1 if "country_prior_hit" in self.hits else 0,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "vendor_slug": self.vendor_slug,
            "category": self.category,
            "score": round(self.score, 6),
            "confidence_floor": round(self.confidence_floor, 6),
            "matched": self.matched,
            "hits": {k: round(v, 6) for k, v in self.hits.items()},
            "public_source": self.public_source,
            "what_it_is": self.what_it_is,
        }


def _norm_lower(value: str | None) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def score_dpi_observation(
    fingerprints: Iterable[Mapping[str, Any]],
    *,
    country: str | None = None,
    signal_type: str | None = None,
    blocking_method: str | None = None,
    text: str | None = None,
) -> dict[str, Any]:
    """Score a single network-blocking observation against Voidly's DPI fingerprint rules.

    Each rule has up to four weighted components:
      - ``country_prior`` (ISO-2 uppercase match)
      - ``signal_type_in`` (lowercase membership)
      - ``blocking_method_in`` (lowercase membership)
      - ``upstream_claim_regex`` (case-insensitive regex over ``text`` / domain / claim)

    A rule matches when ``sum(fired_weights) >= confidence_floor``.
    At most one winner is emitted: highest score, tie-broken by
    ``(regex_hit, blocking_method_hit, country_prior_hit)`` then ``vendor_slug``.
    """
    cc = country.strip().upper() if isinstance(country, str) and country.strip() else ""
    sig = _norm_lower(signal_type)
    method = _norm_lower(blocking_method)
    claim_text = text.strip() if isinstance(text, str) else ""

    scored: list[DPIMatch] = []
    for fp in fingerprints:
        weights = fp.get("weights") or {}
        hits: dict[str, float] = {}

        priors = [str(c).strip().upper() for c in (fp.get("country_prior") or [])]
        if cc and cc in priors:
            w = float(weights.get("country_prior_hit", 0.0))
            if w > 0:
                hits["country_prior_hit"] = w

        sig_set = {_norm_lower(s) for s in (fp.get("signal_type_in") or [])}
        if sig and sig in sig_set:
            w = float(weights.get("signal_type_hit", 0.0))
            if w > 0:
                hits["signal_type_hit"] = w

        method_set = {_norm_lower(m) for m in (fp.get("blocking_method_in") or [])}
        if method and method in method_set:
            w = float(weights.get("blocking_method_hit", 0.0))
            if w > 0:
                hits["blocking_method_hit"] = w

        pattern = fp.get("upstream_claim_regex")
        if claim_text and isinstance(pattern, str) and pattern:
            try:
                if re.search(pattern, claim_text, flags=re.IGNORECASE):
                    w = float(weights.get("regex_hit", 0.0))
                    if w > 0:
                        hits["regex_hit"] = w
            except re.error:
                pass

        total_score = min(1.0, sum(hits.values()))
        floor = float(fp.get("confidence_floor", 0.55))
        scored.append(
            DPIMatch(
                vendor=str(fp.get("vendor", "unknown")),
                vendor_slug=str(fp.get("vendor_slug", "unknown")),
                category=str(fp.get("category", "unknown")),
                score=total_score,
                confidence_floor=floor,
                matched=(total_score + 1e-12 >= floor),
                hits=hits,
                public_source=str(fp.get("public_source", "")),
                what_it_is=str(fp.get("what_it_is", "")),
            )
        )

    scored.sort(
        key=lambda m: (
            1 if m.matched else 0,
            round(m.score, 9),
            m.specificity_rank(),
            m.vendor_slug,
        ),
        reverse=True,
    )
    winners = [m for m in scored if m.matched]
    winner = winners[0] if winners else None
    nonzero = [m for m in scored if m.score > 0]

    return {
        "query": {
            "country": cc or None,
            "signal_type": sig or None,
            "blocking_method": method or None,
            "text": claim_text or None,
        },
        "winner": winner.to_dict() if winner else None,
        "matched_count": len(winners),
        "candidates": [m.to_dict() for m in nonzero],
        "evaluated_rules": len(scored),
    }
