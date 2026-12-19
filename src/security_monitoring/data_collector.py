"""Input readers for Suricata EVE JSON and offline intelligence fixtures."""

import json
import logging
from pathlib import Path

LOGGER = logging.getLogger(__name__)


def load_suricata_events(file_path):
    """Read Suricata eve.json (JSON Lines) or a JSON array.

    Invalid individual JSONL records are skipped with a warning so one damaged
    line does not discard the rest of the log file.
    """
    path = Path(file_path)
    try:
        content = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        LOGGER.error("Cannot read Suricata log %s: %s", path, exc)
        return []

    if not content.strip():
        LOGGER.warning("Suricata log %s is empty", path)
        return []

    try:
        parsed = json.loads(content)
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
            records = parsed["events"]
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            LOGGER.error("Unexpected JSON structure in %s", path)
            return []
        valid = [item for item in records if isinstance(item, dict)]
        LOGGER.info("Loaded %d event(s) from %s", len(valid), path)
        return valid
    except json.JSONDecodeError:
        # Suricata normally writes one JSON object per line.
        records = []
        malformed = 0
        for line_number, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    records.append(item)
                else:
                    malformed += 1
                    LOGGER.warning("Skipping non-object record at %s:%d", path, line_number)
            except json.JSONDecodeError as exc:
                malformed += 1
                LOGGER.warning("Skipping malformed JSON at %s:%d: %s", path, line_number, exc)
        LOGGER.info("Loaded %d event(s) from %s (%d malformed line(s))", len(records), path, malformed)
        return records


def load_vulners_cache(file_path):
    """Load a clearly-labelled local Vulners CVE fixture used only as fallback."""
    path = Path(file_path)
    try:
        with path.open("r", encoding="utf-8") as file_obj:
            data = json.load(file_obj)
    except FileNotFoundError:
        LOGGER.warning("Vulners cache %s does not exist; offline enrichment is unavailable", path)
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.error("Cannot read Vulners cache %s: %s", path, exc)
        return {}

    vulnerabilities = data.get("vulnerabilities", {}) if isinstance(data, dict) else {}
    if not isinstance(vulnerabilities, dict):
        LOGGER.warning("Vulners cache has an unexpected structure: %s", path)
        return {}
    return {str(key).upper(): value for key, value in vulnerabilities.items() if isinstance(value, dict)}


def load_virustotal_cache(file_path):
    """Load clearly-labelled synthetic VT fixtures for offline demonstrations."""
    path = Path(file_path)
    try:
        with path.open("r", encoding="utf-8") as file_obj:
            data = json.load(file_obj)
    except FileNotFoundError:
        LOGGER.warning("VirusTotal fixture cache %s does not exist", path)
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        LOGGER.error("Cannot read VirusTotal fixture cache %s: %s", path, exc)
        return {}

    reports = data.get("reports", {}) if isinstance(data, dict) else {}
    if not isinstance(reports, dict):
        LOGGER.warning("VirusTotal fixture cache has an unexpected structure: %s", path)
        return {}

    normalized = {}
    for ip_address, report in reports.items():
        if isinstance(report, dict):
            item = dict(report)
            item.setdefault("status", "fixture")
            item.setdefault("source", "synthetic_virustotal_fixture")
            normalized[str(ip_address)] = item
    return normalized
