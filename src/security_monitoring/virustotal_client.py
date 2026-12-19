"""Defensive VirusTotal API v3 client for IP reputation enrichment."""

import ipaddress
import logging
import time

import requests

LOGGER = logging.getLogger(__name__)


class VirusTotalClient:
    """Fetch VirusTotal IP reports using the public API v3 endpoint.

    The client performs read-only lookups. It never submits files or requests
    rescans. Public API quotas are low, so callers should cap the number of IPs.
    """

    def __init__(self, api_key, base_url="https://www.virustotal.com/api/v3",
                 timeout=10, max_retries=1, session=None):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.session = session or requests.Session()

    @staticmethod
    def is_global_ip(value):
        """Return True only for a valid globally routable IP address."""
        try:
            return ipaddress.ip_address(str(value)).is_global
        except ValueError:
            return False

    def fetch_ip_report(self, ip_address):
        """Return normalized VT stats for one IP, or a status-only result."""
        try:
            normalized_ip = str(ipaddress.ip_address(str(ip_address)))
        except ValueError:
            LOGGER.warning("VirusTotal lookup skipped: invalid IP %r", ip_address)
            return {"status": "invalid_ip", "source": "virustotal_api"}

        if not self.api_key:
            LOGGER.info("VirusTotal lookup skipped for %s: API key is not configured", normalized_ip)
            return {"status": "skipped_no_api_key", "source": "virustotal_api"}

        url = "%s/ip_addresses/%s" % (self.base_url, normalized_ip)
        headers = {"accept": "application/json", "x-apikey": self.api_key}

        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.get(url, headers=headers, timeout=self.timeout)
                if response.status_code == 429:
                    if attempt >= self.max_retries:
                        LOGGER.warning("VirusTotal rate limit reached for %s (HTTP 429)", normalized_ip)
                        return {"status": "rate_limited", "source": "virustotal_api"}
                    retry_after = response.headers.get("Retry-After", "15")
                    try:
                        delay = max(1.0, min(float(retry_after), 60.0))
                    except (TypeError, ValueError):
                        delay = 15.0
                    LOGGER.warning("VirusTotal returned HTTP 429; retrying in %.1f seconds", delay)
                    time.sleep(delay)
                    continue

                if response.status_code == 404:
                    return {"status": "not_found", "source": "virustotal_api"}
                if response.status_code in (401, 403):
                    LOGGER.error("VirusTotal rejected the API key (HTTP %s)", response.status_code)
                    return {"status": "authentication_error", "source": "virustotal_api"}

                response.raise_for_status()
                payload = response.json()
                attributes = payload.get("data", {}).get("attributes", {})
                stats = attributes.get("last_analysis_stats", {})
                if not isinstance(stats, dict):
                    stats = {}

                normalized_stats = {}
                for key in ("malicious", "suspicious", "harmless", "undetected", "timeout"):
                    try:
                        normalized_stats[key] = max(0, int(stats.get(key, 0)))
                    except (TypeError, ValueError):
                        normalized_stats[key] = 0

                total = sum(normalized_stats.values())
                reputation = attributes.get("reputation")
                try:
                    reputation = int(reputation) if reputation is not None else None
                except (TypeError, ValueError):
                    reputation = None

                LOGGER.info("VirusTotal report received for %s (%d malicious of %d engines)",
                            normalized_ip, normalized_stats["malicious"], total)
                return {
                    "status": "ok" if total else "no_analysis_stats",
                    "source": "virustotal_api",
                    "ip_address": normalized_ip,
                    "malicious": normalized_stats["malicious"],
                    "suspicious": normalized_stats["suspicious"],
                    "harmless": normalized_stats["harmless"],
                    "undetected": normalized_stats["undetected"],
                    "timeout": normalized_stats["timeout"],
                    "total_engines": total,
                    "reputation": reputation,
                    "analysis_date": attributes.get("last_analysis_date"),
                    "permalink": "https://www.virustotal.com/gui/ip-address/%s" % normalized_ip,
                }
            except requests.Timeout as exc:
                LOGGER.warning("VirusTotal timeout for %s: %s", normalized_ip, exc)
            except requests.RequestException as exc:
                LOGGER.warning("VirusTotal request failed for %s: %s", normalized_ip, exc)
            except (ValueError, AttributeError, TypeError) as exc:
                LOGGER.warning("Unexpected VirusTotal response for %s: %s", normalized_ip, exc)
                return {"status": "invalid_response", "source": "virustotal_api"}

            if attempt < self.max_retries:
                time.sleep(min(2 ** attempt, 5))

        return {"status": "unavailable", "source": "virustotal_api"}
