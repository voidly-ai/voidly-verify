"""Minimal stdlib-only HTTPS client for public Voidly observatory and status endpoints."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_BASE_URL = "https://api.voidly.ai"
DEFAULT_TIMEOUT_SECONDS = 15.0
USER_AGENT = "voidly-verify/0.2.0 (+https://github.com/voidly-ai/voidly-verify)"


class VoidlyClientError(RuntimeError):
    """Raised when a public Voidly API request fails or returns invalid JSON."""

    def __init__(self, message: str, *, status_code: int | None = None, url: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.url = url


def _validate_base_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"base_url must be a valid http(s) URL, got: {base_url!r}")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            "Plaintext http:// is only allowed for localhost/loopback; use https:// for remote hosts."
        )
    return base_url.rstrip("/")


class VoidlyClient:
    """Zero-dependency client for public, unauthenticated Voidly endpoints."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.base_url = _validate_base_url(base_url)
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        self.timeout = float(timeout)

    def get_json(self, path: str) -> dict[str, Any]:
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            snippet = exc.read().decode("utf-8", errors="replace")[:200].replace("\n", " ")
            raise VoidlyClientError(
                f"HTTP {exc.code} from {url}: {snippet}",
                status_code=exc.code,
                url=url,
            ) from exc
        except urllib.error.URLError as exc:
            raise VoidlyClientError(
                f"Network error fetching {url}: {exc.reason}",
                url=url,
            ) from exc
        except TimeoutError as exc:
            raise VoidlyClientError(
                f"Timeout fetching {url} after {self.timeout:.1f}s",
                url=url,
            ) from exc

        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise VoidlyClientError(
                f"Invalid JSON from {url}: {exc}",
                url=url,
            ) from exc
        if not isinstance(data, dict):
            raise VoidlyClientError(
                f"Expected JSON object from {url}, got {type(data).__name__}",
                url=url,
            )
        return data

    def health(self) -> dict[str, Any]:
        return self.get_json("/health")

    def sentinel_manifest(self) -> dict[str, Any]:
        return self.get_json("/.well-known/sentinel-manifest.json")

    def vpn_availability(self) -> dict[str, Any]:
        return self.get_json("/v1/vpn/availability")

    def censorship_index(self) -> dict[str, Any]:
        return self.get_json("/v1/censorship-index")

    def dpi_fingerprints(self) -> dict[str, Any]:
        return self.get_json("/v1/atlas/dpi-fingerprints")

    def evasion_leaderboard(self) -> dict[str, Any]:
        return self.get_json("/v1/atlas/evasion/leaderboard")

    def evasion_country(self, country_code: str) -> dict[str, Any]:
        cc = country_code.strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            raise ValueError(f"country_code must be a 2-letter ISO code, got: {country_code!r}")
        return self.get_json(f"/v1/atlas/evasion/{cc}")

    def source_agreement(self) -> dict[str, Any]:
        return self.get_json("/v1/atlas/source-agreement")

    def network_depth(self) -> dict[str, Any]:
        return self.get_json("/v1/measurement/network-depth")

    def get_text(self, path: str) -> str:
        if not path.startswith("/"):
            path = "/" + path
        url = self.base_url + path
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise VoidlyClientError(
                f"HTTP {exc.code} from {url}", status_code=exc.code, url=url
            ) from exc
        except urllib.error.URLError as exc:
            raise VoidlyClientError(f"Network error fetching {url}: {exc.reason}", url=url) from exc
        except TimeoutError as exc:
            raise VoidlyClientError(f"Timeout fetching {url} after {self.timeout:.1f}s", url=url) from exc

    def edge_country(self) -> str:
        """Country of the caller's network as seen by the Voidly edge (Cloudflare ``loc``).

        Reads ``<base_url>/cdn-cgi/trace``, the same edge that serves the API, so no
        third-party geo service is contacted. Returns a 2-letter ISO code.
        """
        text = self.get_text("/cdn-cgi/trace")
        for line in text.splitlines():
            if line.startswith("loc="):
                loc = line.split("=", 1)[1].strip().upper()
                if len(loc) == 2 and loc.isalpha():
                    return loc
                raise VoidlyClientError(
                    f"Voidly edge returned loc={loc!r} (not a 2-letter country code)", url=self.base_url
                )
        raise VoidlyClientError("Voidly edge trace did not include loc=", url=self.base_url)
