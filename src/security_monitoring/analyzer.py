"""Correlation and heuristic risk scoring for Suricata alerts."""

import ipaddress
import logging
import re
from collections import defaultdict

LOGGER = logging.getLogger(__name__)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def extract_cve_ids(events):
    found = set()
    for event in events:
        alert = event.get("alert", {})
        if not isinstance(alert, dict):
            alert = {}
        values = [alert.get("signature", ""), alert.get("category", "")]
        metadata = alert.get("metadata", {})
        values.extend(_flatten_values(metadata))
        for value in values:
            if isinstance(value, str):
                found.update(match.upper() for match in CVE_PATTERN.findall(value))
    return sorted(found)


def _flatten_values(value):
    if isinstance(value, dict):
        result = []
        for nested in value.values():
            result.extend(_flatten_values(nested))
        return result
    if isinstance(value, (list, tuple, set)):
        result = []
        for nested in value:
            result.extend(_flatten_values(nested))
        return result
    return [value]


def _normalize_ip(value):
    if not value:
        return "unknown"
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        LOGGER.warning("Ignoring invalid source IP value: %r", value)
        return "unknown"


def _event_severity(event):
    alert = event.get("alert", {})
    raw = alert.get("severity", 3) if isinstance(alert, dict) else 3
    try:
        severity = int(raw)
    except (TypeError, ValueError):
        severity = 3
    return min(max(severity, 1), 4)


def analyze_events(events, vulnerability_data=None, cvss_threshold=7.0,
                   frequency_reference=5, risk_thresholds=None,
                   ip_reputation_data=None):
    """Correlate Suricata alerts with CVE and VirusTotal IP reputation.

    Risk = 0.50 * normalized CVSS + 0.20 * event frequency +
           0.15 * Suricata severity + 0.15 * VirusTotal detection ratio.
    Unknown CVSS uses a neutral 5.0 baseline; unavailable VT reputation uses
    a neutral 50/100 baseline. Both cases are explicitly marked in the report.
    """
    vulnerability_data = vulnerability_data or {}
    ip_reputation_data = ip_reputation_data or {}
    thresholds = risk_thresholds or {"low": 25.0, "medium": 50.0, "high": 75.0}
    groups = defaultdict(list)

    for event in events:
        if not isinstance(event, dict):
            continue
        event_type = event.get("event_type")
        if event_type and event_type != "alert":
            continue
        alert = event.get("alert", {})
        if not isinstance(alert, dict):
            alert = {}
        signature = str(alert.get("signature") or "Unspecified Suricata alert")
        cves = sorted(set(CVE_PATTERN.findall(signature)))
        metadata = alert.get("metadata", {})
        for value in _flatten_values(metadata):
            if isinstance(value, str):
                cves.extend(match.upper() for match in CVE_PATTERN.findall(value))
        cves = sorted(set(cves))
        # Keep non-CVE alerts too: they remain useful network indicators.
        correlation_values = cves or ["NETWORK-ANOMALY"]
        source_ip = _normalize_ip(event.get("src_ip"))
        for cve_id in correlation_values:
            groups[(source_ip, cve_id)].append({
                "timestamp": event.get("timestamp"),
                "dest_ip": _normalize_ip(event.get("dest_ip")),
                "signature": signature,
                "severity": _event_severity(event),
                "category": alert.get("category", ""),
            })

    threats = []
    for (source_ip, cve_id), grouped_events in sorted(groups.items()):
        occurrence_count = len(grouped_events)
        min_severity = min(item["severity"] for item in grouped_events)
        vulnerability = vulnerability_data.get(cve_id, {}) if cve_id != "NETWORK-ANOMALY" else {}
        raw_cvss = vulnerability.get("cvss_score")
        try:
            cvss_score = float(raw_cvss) if raw_cvss is not None else None
        except (TypeError, ValueError):
            cvss_score = None
        cvss_known = cvss_score is not None and 0.0 <= cvss_score <= 10.0
        scoring_cvss = cvss_score if cvss_known else 5.0

        cvss_component = scoring_cvss * 10.0
        frequency_component = min(occurrence_count / max(int(frequency_reference), 1), 1.0) * 100.0
        severity_component = ((4.0 - min_severity) / 3.0) * 100.0
        vt_report = ip_reputation_data.get(source_ip, {})
        try:
            vt_malicious = max(0, int(vt_report.get("malicious", 0)))
            vt_total = max(0, int(vt_report.get("total_engines", 0)))
        except (TypeError, ValueError):
            vt_malicious, vt_total = 0, 0
        vt_known = vt_report.get("status") in ("ok", "fixture") and vt_total > 0
        vt_detection_component = (min(vt_malicious / float(vt_total), 1.0) * 100.0) if vt_known else 50.0
        risk_score = (
            (0.50 * cvss_component)
            + (0.20 * frequency_component)
            + (0.15 * severity_component)
            + (0.15 * vt_detection_component)
        )
        risk_score = round(min(max(risk_score, 0.0), 100.0), 2)
        risk_level = _risk_level(risk_score, thresholds)

        signatures = sorted({item["signature"] for item in grouped_events})
        destinations = sorted({item["dest_ip"] for item in grouped_events if item["dest_ip"] != "unknown"})
        categories = sorted({item["category"] for item in grouped_events if item["category"]})
        threats.append({
            "source_ip": source_ip,
            "cve_id": None if cve_id == "NETWORK-ANOMALY" else cve_id,
            "correlation_key": source_ip + "|" + cve_id,
            "occurrences": occurrence_count,
            "first_seen": min((item["timestamp"] for item in grouped_events if item["timestamp"]), default=None),
            "last_seen": max((item["timestamp"] for item in grouped_events if item["timestamp"]), default=None),
            "destination_ips": destinations,
            "signatures": signatures,
            "categories": categories,
            "suricata_severity": min_severity,
            "cvss_score": cvss_score,
            "cvss_version": vulnerability.get("cvss_version"),
            "cvss_threshold_exceeded": bool(cvss_known and cvss_score >= float(cvss_threshold)),
            "vulnerability_description": vulnerability.get("description", ""),
            "vulnerability_source": vulnerability.get("source", "not_available"),
            "vulnerability_source_url": vulnerability.get("source_url"),
            "cvss_known": cvss_known,
            "virustotal_status": vt_report.get("status", "not_available"),
            "virustotal_source": vt_report.get("source", "not_available"),
            "virustotal_malicious": vt_malicious,
            "virustotal_suspicious": vt_report.get("suspicious"),
            "virustotal_total_engines": vt_total,
            "virustotal_reputation": vt_report.get("reputation"),
            "virustotal_permalink": vt_report.get("permalink"),
            "virustotal_known": vt_known,
            "data_completeness": "complete" if cvss_known and vt_known else "partial_external_intelligence",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_factors": {
                "cvss_component": round(cvss_component, 2),
                "frequency_component": round(frequency_component, 2),
                "suricata_severity_component": round(severity_component, 2),
                "virustotal_detection_component": round(vt_detection_component, 2),
                "virustotal_detection_ratio": round(vt_malicious / float(vt_total), 4) if vt_known else None,
                "virustotal_used_for_score": vt_known,
                "cvss_used_for_score": scoring_cvss,
                "frequency_reference": max(int(frequency_reference), 1),
            },
        })

    threats.sort(key=lambda item: (-item["risk_score"], item["source_ip"], item["cve_id"] or ""))
    LOGGER.info("Analysis produced %d correlated threat group(s)", len(threats))
    return threats


def _risk_level(score, thresholds):
    low = float(thresholds.get("low", 25.0))
    medium = float(thresholds.get("medium", 50.0))
    high = float(thresholds.get("high", 75.0))
    if score >= high:
        return "critical"
    if score >= medium:
        return "high"
    if score >= low:
        return "medium"
    return "low"
