"""JSON/CSV reporting and PNG chart generation."""

import json
import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

LOGGER = logging.getLogger(__name__)
RISK_LEVELS = ["low", "medium", "high", "critical"]


def generate_reports(threats, output_dir, report_format="both", metadata=None):
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    metadata = dict(metadata or {})
    summary = {
        "total_threat_groups": len(threats),
        "total_observed_alerts": sum(int(item.get("occurrences", 0)) for item in threats),
        "unique_source_ips": len({item.get("source_ip") for item in threats}),
        "risk_levels": {level: sum(1 for item in threats if item.get("risk_level") == level) for level in RISK_LEVELS},
    }
    report = {
        "report_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "metadata": metadata,
        "threats": threats,
    }

    written = []
    if report_format in ("json", "both"):
        json_path = output_path / "threat_report.json"
        with json_path.open("w", encoding="utf-8") as file_obj:
            json.dump(report, file_obj, ensure_ascii=False, indent=2)
        written.append(str(json_path))
    if report_format in ("csv", "both"):
        csv_path = output_path / "threat_report.csv"
        flattened = [_flatten_threat(item) for item in threats]
        columns = [
            "source_ip", "cve_id", "occurrences", "suricata_severity", "cvss_score",
            "cvss_version", "virustotal_status", "virustotal_malicious",
            "virustotal_suspicious", "virustotal_total_engines", "virustotal_reputation",
            "virustotal_known", "risk_score", "risk_level", "response_action",
            "cvss_known", "vulnerability_source", "first_seen", "last_seen",
            "destination_ips", "signatures", "vulnerability_description",
        ]
        dataframe = pd.DataFrame(flattened, columns=columns)
        dataframe.to_csv(csv_path, index=False, encoding="utf-8-sig")
        written.append(str(csv_path))

    top_chart = output_path / "top_source_ips.png"
    risk_chart = output_path / "risk_distribution.png"
    _plot_top_sources(threats, top_chart)
    _plot_risk_distribution(summary["risk_levels"], risk_chart)
    written.extend([str(top_chart), str(risk_chart)])

    LOGGER.info("Reports and charts saved to %s", output_path)
    return report, written


def _flatten_threat(threat):
    row = dict(threat)
    for key in ("destination_ips", "signatures", "categories"):
        value = row.get(key, [])
        row[key] = "; ".join(str(item) for item in value) if isinstance(value, list) else str(value)
    row.pop("risk_factors", None)
    row.pop("correlation_key", None)
    return row


def _plot_top_sources(threats, output_path):
    counts = Counter()
    for threat in threats:
        counts[threat.get("source_ip", "unknown")] += int(threat.get("occurrences", 0))
    top_items = counts.most_common(5)

    figure, axis = plt.subplots(figsize=(9, 5))
    if top_items:
        labels = [item[0] for item in top_items]
        values = [item[1] for item in top_items]
        axis.bar(labels, values)
        axis.set_ylabel("Observed alert count")
        axis.set_xlabel("Source IP")
        axis.tick_params(axis="x", labelrotation=25)
    else:
        axis.text(0.5, 0.5, "No alert data", ha="center", va="center", transform=axis.transAxes)
        axis.set_axis_off()
    axis.set_title("Top source IP addresses by alert count")
    figure.tight_layout()
    figure.savefig(output_path, dpi=160)
    plt.close(figure)


def _plot_risk_distribution(risk_counts, output_path):
    values = [int(risk_counts.get(level, 0)) for level in RISK_LEVELS]
    figure, axis = plt.subplots(figsize=(8, 5))
    axis.bar(RISK_LEVELS, values)
    axis.set_ylabel("Threat group count")
    axis.set_xlabel("Risk level")
    axis.set_title("Threat distribution by risk level")
    axis.set_ylim(bottom=0)
    figure.tight_layout()
    figure.savefig(output_path, dpi=160)
    plt.close(figure)
