"""Best-effort CISA Known Exploited Vulnerabilities (KEV) enrichment."""
from __future__ import annotations

import logging
import threading
import time

import requests

logger = logging.getLogger(__name__)

_CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CACHE_TTL_SECONDS = 6 * 60 * 60
_MAX_STALE_SECONDS = 24 * 60 * 60
_cache_lock = threading.Lock()
_catalog: dict[str, dict] = {}
_catalog_loaded_at = 0.0
_last_attempt_at = 0.0
_catalog_available = False


def get_kev_entries(cve_ids: list[str]) -> dict[str, dict]:
    """Return CISA metadata for CVEs; a catalog outage never fails a scan."""
    global _catalog, _catalog_loaded_at, _catalog_available, _last_attempt_at
    now = time.monotonic()
    if now - _catalog_loaded_at >= _CACHE_TTL_SECONDS and now - _last_attempt_at >= 60:
        with _cache_lock:
            now = time.monotonic()
            if now - _catalog_loaded_at >= _CACHE_TTL_SECONDS and now - _last_attempt_at >= 60:
                _last_attempt_at = now
                try:
                    response = requests.get(_CATALOG_URL, timeout=(3.05, 15))
                    response.raise_for_status()
                    payload = response.json()
                    entries = payload.get("vulnerabilities", [])
                    fresh = {
                        item["cveID"].upper(): {
                            "date_added": item.get("dateAdded"),
                            "due_date": item.get("dueDate"),
                            "known_ransomware_use": item.get("knownRansomwareCampaignUse"),
                            "vendor_project": item.get("vendorProject"),
                            "vulnerability_name": item.get("vulnerabilityName"),
                            "catalog_version": payload.get("catalogVersion"),
                        }
                        for item in entries
                        if isinstance(item, dict) and item.get("cveID")
                    }
                    _catalog = fresh
                    _catalog_loaded_at = now
                    _catalog_available = True
                except (requests.RequestException, ValueError, TypeError) as exc:
                    # Keep a previously fetched catalog available on refresh errors.
                    logger.warning("CISA KEV catalog refresh failed: %s", exc)
                    if not _catalog:
                        _catalog_loaded_at = now - _CACHE_TTL_SECONDS + 60
    if not catalog_available():
        return {}
    return {cve.upper(): _catalog[cve.upper()] for cve in set(cve_ids) if cve and cve.upper() in _catalog}


def catalog_available() -> bool:
    """Whether a catalog snapshot has ever loaded successfully this process."""
    return _catalog_available and (time.monotonic() - _catalog_loaded_at) <= _MAX_STALE_SECONDS
