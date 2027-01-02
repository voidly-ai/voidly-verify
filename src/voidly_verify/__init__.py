"""voidly-verify: Zero-dependency CLI & library for verifiable censorship, DPI, and VPN checks."""

from .client import DEFAULT_BASE_URL, VoidlyClient, VoidlyClientError
from .crypto import (
    build_snapshot_receipt,
    canonical_json_bytes,
    diff_snapshots,
    sha256_canonical,
    sign_sentinel_payload,
    verify_sentinel_signature,
    verify_snapshot_receipt,
)
from .dpi import DPIMatch, score_dpi_observation
from .pq_tls import clean_hosts, parse_handshake_output, scan_hosts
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

__version__ = "0.2.29"

__all__ = [
    "DEFAULT_BASE_URL",
    "CheckResult",
    "DPIMatch",
    "VoidlyClient",
    "VoidlyClientError",
    "__version__",
    "build_country_risk_report",
    "build_snapshot_receipt",
    "canonical_json_bytes",
    "clean_hosts",
    "diff_snapshots",
    "lookup_country_dossier",
    "parse_handshake_output",
    "scan_hosts",
    "score_dpi_observation",
    "sha256_canonical",
    "sign_sentinel_payload",
    "verify_censorship_index",
    "verify_dpi_catalog",
    "verify_evasion_leaderboard",
    "verify_health",
    "verify_network_depth",
    "verify_sentinel_manifest",
    "verify_sentinel_signature",
    "verify_snapshot_receipt",
    "verify_source_agreement",
    "verify_vpn_availability",
]
