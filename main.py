"""Command-line entry point for the educational security monitor."""

import argparse
import logging
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
SRC_PATH = PROJECT_ROOT / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from security_monitoring.analyzer import analyze_events, extract_cve_ids
from security_monitoring.config import get_vulners_api_key, get_virustotal_api_key, load_config
from security_monitoring.data_collector import (
    load_vulners_cache, load_suricata_events, load_virustotal_cache,
)
from security_monitoring.vulners_client import VulnersClient
from security_monitoring.virustotal_client import VirusTotalClient
from security_monitoring.reporter import generate_reports
from security_monitoring.responder import respond_to_threats


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Educational security monitoring: Suricata logs + VirusTotal IP reputation + Vulners CVE enrichment."
    )
    parser.add_argument("--logs", default="logs/sample_suricata.json", help="Path to Suricata eve.json/JSONL")
    parser.add_argument("--config", default="config.example.json", help="Path to JSON configuration file")
    parser.add_argument("--output-dir", default=None, help="Directory for reports and PNG charts")
    parser.add_argument("--cvss-threshold", type=float, default=None, help="CVSS threshold for a vulnerability flag (0..10)")
    parser.add_argument("--report-format", choices=("json", "csv", "both"), default="both", help="Report format")
    parser.add_argument("--offline", action="store_true", help="Skip live Vulners/VirusTotal APIs and use bundled demonstration snapshots")
    return parser.parse_args(argv)


def configure_logging(log_file):
    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")

    # Avoid duplicate handlers if main() is invoked more than once in tests.
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        handler.close()

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)
    root_logger.addHandler(console_handler)


def _resolve_path(path_value):
    path = Path(path_value)
    return path if path.is_absolute() else PROJECT_ROOT / path


def main(argv=None):
    args = parse_args(argv)
    config_path = _resolve_path(args.config)
    config = load_config(config_path)

    log_file = _resolve_path(config.get("paths", {}).get("log_file", "logs/monitor.log"))
    configure_logging(log_file)
    logger = logging.getLogger("security_monitoring")
    logger.info("Starting security monitoring run")

    log_path = _resolve_path(args.logs)
    events = load_suricata_events(log_path)
    cve_ids = extract_cve_ids(events)

    # Enrich CVE identifiers from Suricata signatures using Vulners.
    vulners_settings = config.get("vulners", {})
    cache_path = _resolve_path(config.get("paths", {}).get("vulners_cache", "data/vulners_cache.json"))
    cache = load_vulners_cache(cache_path)
    vulnerability_data = {}
    vulners_status = "skipped_offline" if args.offline else "skipped_no_api_key"
    vulners_api_successes = 0
    vulners_api_key = get_vulners_api_key(config)

    if not args.offline and cve_ids and vulners_api_key:
        client = VulnersClient(
            api_key=vulners_api_key,
            base_url=vulners_settings.get("base_url", "https://vulners.com/api/v3/search/id/"),
            timeout=vulners_settings.get("timeout_seconds", 10),
            max_retries=vulners_settings.get("max_retries", 1),
        )
        api_results = client.fetch_cves(cve_ids)
        vulnerability_data.update(api_results)
        vulners_api_successes = len(api_results)
        vulners_status = "connected" if api_results else "unavailable_or_no_records"
    elif not cve_ids:
        vulners_status = "not_needed_no_cve_ids"
    elif not args.offline:
        logger.warning("VULNERS_API_KEY is not configured; live Vulners lookups are disabled")

    # Correlate each Suricata source IP with VirusTotal IP reputation.
    vt_settings = config.get("virustotal", {})
    vt_cache_path = _resolve_path(config.get("paths", {}).get("virustotal_cache", "data/virustotal_cache.json"))
    vt_cache = load_virustotal_cache(vt_cache_path)
    ip_addresses = sorted({
        str(event.get("src_ip")) for event in events
        if event.get("event_type", "alert") == "alert" and event.get("src_ip")
    })
    ip_reputation_data = {}
    vt_api_successes = 0
    vt_fixture_hits = 0
    vt_skipped_non_global = []
    vt_queried_ips = []
    vt_api_key = get_virustotal_api_key(config)
    vt_status = "skipped_offline" if args.offline else "skipped_no_api_key"

    if args.offline:
        ip_reputation_data.update({ip: vt_cache[ip] for ip in ip_addresses if ip in vt_cache})
        vt_fixture_hits = len(ip_reputation_data)
    elif vt_api_key:
        vt_client = VirusTotalClient(
            api_key=vt_api_key,
            base_url=vt_settings.get("base_url", "https://www.virustotal.com/api/v3"),
            timeout=vt_settings.get("timeout_seconds", 10),
            max_retries=vt_settings.get("max_retries", 1),
        )
        max_ips = min(4, max(1, int(vt_settings.get("max_ips_per_run", 4))))
        interval = max(0.0, float(vt_settings.get("min_interval_seconds", 15)))
        queryable_ips = []
        for ip_address in ip_addresses:
            if VirusTotalClient.is_global_ip(ip_address):
                queryable_ips.append(ip_address)
            else:
                vt_skipped_non_global.append(ip_address)
                logger.info("Not sending non-global/test IP %s to VirusTotal", ip_address)
                if ip_address in vt_cache:
                    ip_reputation_data[ip_address] = vt_cache[ip_address]
                    vt_fixture_hits += 1

        for index, ip_address in enumerate(queryable_ips[:max_ips]):
            if index:
                time.sleep(interval)
            report = vt_client.fetch_ip_report(ip_address)
            vt_queried_ips.append(ip_address)
            if report.get("status") == "ok":
                ip_reputation_data[ip_address] = report
                vt_api_successes += 1
            elif ip_address in vt_cache:
                logger.warning("VirusTotal lookup for %s did not provide a report; using labelled demo fixture", ip_address)
                ip_reputation_data[ip_address] = vt_cache[ip_address]
                vt_fixture_hits += 1
            else:
                ip_reputation_data[ip_address] = report

        for ip_address in queryable_ips[max_ips:]:
            if ip_address in vt_cache:
                ip_reputation_data[ip_address] = vt_cache[ip_address]
                vt_fixture_hits += 1
            else:
                ip_reputation_data[ip_address] = {"status": "skipped_query_limit", "source": "virustotal_api"}
        if not queryable_ips:
            vt_status = "no_globally_routable_ips_in_log"
        else:
            vt_status = "connected" if vt_api_successes else "unavailable_or_no_reports"
    else:
        logger.warning("VT_API_KEY is not configured; live VirusTotal lookups are disabled")
        for ip_address in ip_addresses:
            if ip_address in vt_cache:
                ip_reputation_data[ip_address] = vt_cache[ip_address]
                vt_fixture_hits += 1
        vt_status = "using_demo_fixtures_no_api_key" if vt_fixture_hits else "skipped_no_api_key"

    cache_hits = 0
    for cve_id in cve_ids:
        if cve_id not in vulnerability_data and cve_id in cache:
            cached = dict(cache[cve_id])
            cached.setdefault("source", "bundled_vulners_reference_cache")
            cached.setdefault("source_url", "https://vulners.com/cve/" + cve_id)
            vulnerability_data[cve_id] = cached
            cache_hits += 1

    analysis_settings = config.get("analysis", {})
    cvss_threshold = args.cvss_threshold if args.cvss_threshold is not None else analysis_settings.get("cvss_threshold", 7.0)
    if not 0.0 <= float(cvss_threshold) <= 10.0:
        logger.error("CVSS threshold must be between 0 and 10; using configured default")
        cvss_threshold = analysis_settings.get("cvss_threshold", 7.0)

    threats = analyze_events(
        events,
        vulnerability_data=vulnerability_data,
        cvss_threshold=cvss_threshold,
        frequency_reference=analysis_settings.get("frequency_reference", 5),
        risk_thresholds=analysis_settings.get("risk_thresholds"),
        ip_reputation_data=ip_reputation_data,
    )
    threats = respond_to_threats(threats)

    output_dir = _resolve_path(args.output_dir or config.get("paths", {}).get("output_dir", "reports"))
    try:
        display_log_path = str(log_path.relative_to(PROJECT_ROOT))
    except ValueError:
        display_log_path = str(log_path)

    metadata = {
        "input_log": display_log_path,
        "suricata_events_loaded": len(events),
        "cve_ids_found": cve_ids,
        "data_sources": {
            "suricata_eve_json": {"status": "loaded" if events else "empty_or_unavailable", "records": len(events)},
            "vulners_cve_api": {"status": vulners_status, "records": vulners_api_successes},
            "bundled_vulners_cache": {"status": "used" if cache_hits else "not_needed_or_no_match", "records": cache_hits},
            "virustotal_ip_api_v3": {
                "status": vt_status,
                "successful_reports": vt_api_successes,
                "synthetic_fixture_reports": vt_fixture_hits,
                "queried_ips": vt_queried_ips,
                "skipped_non_global_ips": vt_skipped_non_global,
                "note": "Only globally routable source IPs are sent to VirusTotal. TEST-NET/private/reserved sample IPs use clearly labelled synthetic fixtures or remain unknown.",
            },
        },
        "risk_formula": "0.50*(CVSS*10) + 0.20*min(event_count/frequency_reference,1)*100 + 0.15*((4-min_suricata_severity)/3)*100 + 0.15*(VirusTotal malicious_engines/total_engines)*100",
        "unknown_intelligence_policy": "Unknown CVSS uses a neutral 5.0 baseline; unavailable VirusTotal reputation uses a neutral 50/100 baseline. Both are explicitly marked unknown and must not be interpreted as clean.",
        "cvss_threshold": float(cvss_threshold),
        "offline_mode": bool(args.offline),
        "note": "Response actions are simulations only; the program does not change firewall or host settings.",
    }

    _, written = generate_reports(threats, output_dir, args.report_format, metadata)
    logger.info("Run finished: %d threat group(s); output files: %s", len(threats), ", ".join(written))
    print("\nAnalysis complete. Threat groups: %d" % len(threats))
    for item in written:
        print("Created: %s" % item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
