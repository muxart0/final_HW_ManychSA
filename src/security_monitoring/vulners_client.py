"""Defensive REST client for the Vulners CVE details API (v3)."""

import logging
import time

import requests

LOGGER = logging.getLogger(__name__)


def _as_float(value):
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0.0 <= score <= 10.0 else None


def extract_cvss(record):
    """Return the best available CVSS score/version from one Vulners bulletin."""
    if not isinstance(record, dict):
        return None, None

    # Prefer CVSS v4, then v3, then the common Vulners cvss field, then v2.
    candidates = (
        (record.get("cvss4"), "4.0"),
        (record.get("cvss3"), "3.1"),
        (record.get("cvss"), None),
        (record.get("cvss2"), "2.0"),
    )
    for value, fallback_version in candidates:
        if not isinstance(value, dict):
            continue
        # CVSS 3/4 values may be nested below cvssV3/cvssV4.
        nested = None
        for key in ("cvssV4", "cvssV3", "cvssV2"):
            if isinstance(value.get(key), dict):
                nested = value[key]
                break
        source = nested or value
        score = _as_float(source.get("baseScore", source.get("score")))
        if score is not None:
            version = source.get("version") or fallback_version
            return score, str(version) if version else None
    return None, None


def _extract_description(record):
    description = record.get("description", "") if isinstance(record, dict) else ""
    if isinstance(description, dict):
        return str(description.get("text") or description.get("value") or "")
    return str(description or "")


def _unwrap_vulners_response(payload):
    """Normalize documented v3 envelope and tolerate direct response variants."""
    if not isinstance(payload, dict):
        raise ValueError("Vulners response must be a JSON object")

    result = payload.get("result")
    if isinstance(result, str) and result.lower() not in ("ok", "success"):
        data = payload.get("data")
        message = data.get("error") if isinstance(data, dict) else None
        raise ValueError("Vulners API error: %s" % (message or result))

    data = payload.get("data")
    if isinstance(data, dict):
        # Documented v3 response: {"result":"OK", "data": {"CVE-...": {...}}}
        return data
    if isinstance(data, list):
        return data
    # Some API deployments / proxies return the ID mapping directly.
    if "id" in payload or any(str(key).upper().startswith("CVE-") for key in payload):
        return payload
    raise ValueError("Vulners response does not contain a valid data object")


def _normalize_vulners_response(payload, requested_ids):
    records = _unwrap_vulners_response(payload)
    normalized = {}

    if isinstance(records, dict):
        iterable = []
        for key, value in records.items():
            if isinstance(value, dict):
                item = dict(value)
                item.setdefault("id", key)
                iterable.append(item)
        # A direct single-record result can also be returned as {id: CVE, ...}.
        if not iterable and records.get("id"):
            iterable = [records]
    else:
        iterable = [item for item in records if isinstance(item, dict)]

    requested = {item.upper() for item in requested_ids}
    for record in iterable:
        cve_id = str(record.get("id") or record.get("bulletinId") or "").upper()
        if not cve_id and isinstance(record.get("cvelist"), list):
            candidates = [str(item).upper() for item in record["cvelist"]]
            cve_id = next((item for item in candidates if item in requested), "")
        if cve_id not in requested:
            continue

        score, version = extract_cvss(record)
        description = _extract_description(record)
        title = str(record.get("title") or cve_id)
        source_url = record.get("href") or ("https://vulners.com/cve/" + cve_id)
        normalized[cve_id] = {
            "cve_id": cve_id,
            "cvss_score": score,
            "cvss_version": version,
            "description": description,
            "title": title,
            "source": "vulners_api",
            "source_url": source_url,
            "published": record.get("published"),
            "modified": record.get("modified"),
            "vulners_bulletin_type": record.get("type"),
        }

    return normalized


class VulnersClient:
    """Fetch CVE bulletins in batches with timeout, HTTP 429 and server-error retries."""

    def __init__(self, api_key, base_url="https://vulners.com/api/v3/search/id/",
                 timeout=10, max_retries=1, session=None):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = max(1, int(timeout))
        self.max_retries = max(0, int(max_retries))
        self.session = session or requests.Session()

    def fetch_cves(self, cve_ids):
        normalized = sorted({str(item).upper() for item in cve_ids if item})
        if not normalized:
            return {}
        if not self.api_key:
            LOGGER.warning("VULNERS_API_KEY is not configured; live Vulners lookup is disabled")
            return {}

        results = {}
        # Vulners documents up to 100 bulletin IDs in one full-data request.
        for start in range(0, len(normalized), 100):
            batch = normalized[start:start + 100]
            batch_results = self._fetch_batch(batch)
            results.update(batch_results)
        return results

    def _fetch_batch(self, cve_ids):
        headers = {
            "X-Api-Key": self.api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "educational-security-monitor/1.1",
        }
        body = {"id": cve_ids, "fields": ["*"]}

        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.post(
                    self.base_url,
                    json=body,
                    headers=headers,
                    timeout=self.timeout,
                )
                if (response.status_code == 429 or response.status_code >= 500) and attempt < self.max_retries:
                    delay = _retry_delay(response, attempt)
                    LOGGER.warning(
                        "Vulners API returned HTTP %s; retrying in %s second(s)",
                        response.status_code, delay,
                    )
                    time.sleep(delay)
                    continue
                response.raise_for_status()
                return _normalize_vulners_response(response.json(), cve_ids)
            except requests.Timeout as exc:
                LOGGER.warning("Vulners API timeout (attempt %d/%d): %s", attempt + 1, self.max_retries + 1, exc)
            except requests.HTTPError as exc:
                LOGGER.error("Vulners API HTTP error: %s", exc)
                return {}
            except requests.RequestException as exc:
                LOGGER.error("Vulners API connection error: %s", exc)
            except (ValueError, TypeError) as exc:
                LOGGER.error("Vulners API returned invalid JSON/data: %s", exc)
                return {}

            if attempt < self.max_retries:
                time.sleep(_retry_delay(None, attempt))

        LOGGER.error("Vulners API could not be reached; available local data will be used")
        return {}


def _retry_delay(response, attempt):
    if response is not None:
        retry_after = response.headers.get("Retry-After")
        if retry_after:
            try:
                return min(max(float(retry_after), 0.0), 5.0)
            except (TypeError, ValueError):
                pass
    return min(1.0 * (2 ** attempt), 5.0)
