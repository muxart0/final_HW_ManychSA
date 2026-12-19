import json
from pathlib import Path

import pytest

from security_monitoring.analyzer import analyze_events, extract_cve_ids
from security_monitoring.data_collector import load_suricata_events
from security_monitoring.vulners_client import VulnersClient, extract_cvss
from security_monitoring.reporter import generate_reports
from security_monitoring.responder import respond_to_threats
from security_monitoring.virustotal_client import VirusTotalClient


class FakeResponse:
    def __init__(self, payload, status_code=200, headers=None):
        self._payload = payload
        self.status_code = status_code
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError("HTTP %s" % self.status_code)

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.responses.pop(0)

    def post(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.responses.pop(0)


def make_event(src_ip, signature, severity=1, event_type="alert"):
    return {
        "event_type": event_type,
        "timestamp": "2026-12-19T10:00:00+00:00",
        "src_ip": src_ip,
        "dest_ip": "192.0.2.10",
        "alert": {"signature": signature, "severity": severity, "category": "test"},
    }


def test_load_suricata_jsonl_skips_bad_lines(tmp_path):
    log_path = tmp_path / "eve.json"
    log_path.write_text(
        json.dumps(make_event("203.0.113.10", "CVE-2021-44228 test"))
        + "\nnot-json\n"
        + json.dumps(make_event("203.0.113.11", "CVE-2017-0144 test")),
        encoding="utf-8",
    )
    events = load_suricata_events(log_path)
    assert len(events) == 2


def test_extract_cve_ids_from_signature_and_metadata():
    events = [
        make_event("203.0.113.10", "Possible exploit CVE-2021-44228"),
        {
            "event_type": "alert",
            "alert": {
                "signature": "test signature",
                "metadata": {"cve": ["CVE-2017-0144"]},
            },
        },
    ]
    assert extract_cve_ids(events) == ["CVE-2017-0144", "CVE-2021-44228"]


def test_analysis_correlates_by_source_ip_and_cve_and_ignores_flow():
    events = [
        make_event("203.0.113.10", "CVE-2021-44228 exploit"),
        make_event("203.0.113.10", "CVE-2021-44228 exploit"),
        make_event("198.51.100.20", "CVE-2021-44228 exploit"),
        make_event("192.0.2.200", "flow record", event_type="flow"),
    ]
    threats = analyze_events(events, {"CVE-2021-44228": {"cvss_score": 10.0}}, frequency_reference=5)
    assert len(threats) == 2
    by_ip = {item["source_ip"]: item for item in threats}
    assert by_ip["203.0.113.10"]["occurrences"] == 2
    assert by_ip["198.51.100.20"]["occurrences"] == 1
    assert by_ip["203.0.113.10"]["cve_id"] == "CVE-2021-44228"


def test_risk_formula_and_level_are_calculated():
    events = [make_event("203.0.113.10", "CVE-2021-44228 exploit") for _ in range(5)]
    threats = analyze_events(
        events,
        {"CVE-2021-44228": {"cvss_score": 9.0, "cvss_version": "3.1"}},
        frequency_reference=5,
    )
    threat = threats[0]
    # 0.50*90 + 0.20*100 + 0.15*100 + 0.15*50 (unknown VT baseline) = 87.5
    assert threat["risk_score"] == 87.5
    assert threat["risk_level"] == "critical"
    assert threat["cvss_threshold_exceeded"] is True


def test_unknown_cvss_and_virustotal_are_explicitly_marked_as_partial():
    threats = analyze_events([make_event("203.0.113.10", "Unmapped exploit")])
    assert threats[0]["cvss_known"] is False
    assert threats[0]["virustotal_known"] is False
    assert threats[0]["data_completeness"] == "partial_external_intelligence"
    assert threats[0]["risk_factors"]["cvss_used_for_score"] == 5.0
    assert threats[0]["risk_factors"]["virustotal_detection_component"] == 50.0


def test_vulners_client_parses_response_and_sends_authenticated_batch_request():
    payload = {
        "result": "OK",
        "data": {
            "CVE-2021-44228": {
                "id": "CVE-2021-44228",
                "title": "Apache Log4j RCE",
                "description": "Example description",
                "cvss": {"score": 10.0, "vector": "CVSS:3.1/AV:N"},
                "cvss3": {"cvssV3": {"baseScore": 10.0, "version": "3.1"}},
                "href": "https://vulners.com/cve/CVE-2021-44228",
                "published": "2021-12-10T00:00:00",
            }
        },
    }
    session = FakeSession([FakeResponse(payload)])
    client = VulnersClient("test-vulners-key", session=session)
    result = client.fetch_cves(["cve-2021-44228"])
    assert result["CVE-2021-44228"]["cvss_score"] == 10.0
    assert result["CVE-2021-44228"]["source"] == "vulners_api"
    assert session.calls[0][0][0].endswith("/api/v3/search/id/")
    assert session.calls[0][1]["headers"]["X-Api-Key"] == "test-vulners-key"
    assert session.calls[0][1]["json"]["id"] == ["CVE-2021-44228"]


def test_extract_cvss_supports_vulners_cvss3_and_common_cvss_fields():
    score, version = extract_cvss({
        "cvss3": {"cvssV3": {"baseScore": 8.8, "version": "3.1"}}
    })
    assert score == 8.8
    assert version == "3.1"
    score, _ = extract_cvss({"cvss": {"score": 7.5}})
    assert score == 7.5


def test_vulners_client_retries_http_429(monkeypatch):
    monkeypatch.setattr("security_monitoring.vulners_client.time.sleep", lambda _delay: None)
    session = FakeSession([
        FakeResponse({}, status_code=429, headers={"Retry-After": "0"}),
        FakeResponse({"result": "OK", "data": {}}),
    ])
    client = VulnersClient("test-vulners-key", max_retries=1, session=session)
    assert client.fetch_cves(["CVE-2021-44228"]) == {}
    assert len(session.calls) == 2


def test_vulners_client_handles_api_error_envelope():
    session = FakeSession([FakeResponse({"result": "ERROR", "data": {"error": "bad key"}})])
    client = VulnersClient("invalid-key", session=session)
    assert client.fetch_cves(["CVE-2021-44228"]) == {}


def test_responder_assigns_simulated_actions(capsys):
    threats = [
        {"risk_level": "critical", "source_ip": "203.0.113.10", "risk_score": 90, "occurrences": 3},
        {"risk_level": "high", "source_ip": "198.51.100.20", "risk_score": 70, "occurrences": 2},
        {"risk_level": "low", "source_ip": "192.0.2.10", "risk_score": 10, "occurrences": 1},
    ]
    respond_to_threats(threats)
    output = capsys.readouterr().out
    assert "SIMULATED BLOCK" in output
    assert threats[0]["response_action"] == "simulated_ip_block_and_notification"
    assert threats[1]["response_action"] == "notification_only"
    assert threats[2]["response_action"] == "logged"



def test_virustotal_client_parses_ip_report_and_uses_api_key_header():
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 4, "suspicious": 1, "harmless": 20,
                    "undetected": 5, "timeout": 0,
                },
                "reputation": -12,
                "last_analysis_date": 1760000000,
            }
        }
    }
    session = FakeSession([FakeResponse(payload)])
    client = VirusTotalClient("test-api-key", session=session)
    result = client.fetch_ip_report("8.8.8.8")
    assert result["status"] == "ok"
    assert result["malicious"] == 4
    assert result["total_engines"] == 30
    assert result["reputation"] == -12
    assert session.calls[0][0][0].endswith("/ip_addresses/8.8.8.8")
    assert session.calls[0][1]["headers"]["x-apikey"] == "test-api-key"


def test_virustotal_client_retries_http_429(monkeypatch):
    monkeypatch.setattr("security_monitoring.virustotal_client.time.sleep", lambda _delay: None)
    session = FakeSession([
        FakeResponse({}, status_code=429, headers={"Retry-After": "1"}),
        FakeResponse({"data": {"attributes": {"last_analysis_stats": {
            "malicious": 1, "suspicious": 0, "harmless": 4, "undetected": 5
        }}}}),
    ])
    client = VirusTotalClient("test-api-key", max_retries=1, session=session)
    result = client.fetch_ip_report("1.1.1.1")
    assert result["status"] == "ok"
    assert len(session.calls) == 2


def test_virustotal_report_is_correlated_into_risk_score():
    event = make_event("203.0.113.10", "Unmapped network alert", severity=1)
    baseline = analyze_events([event])[0]
    enriched = analyze_events([event], ip_reputation_data={
        "203.0.113.10": {
            "status": "ok", "source": "virustotal_api", "malicious": 8,
            "suspicious": 1, "total_engines": 10,
        }
    })[0]
    assert enriched["virustotal_malicious"] == 8
    assert enriched["risk_factors"]["virustotal_detection_component"] == 80.0
    assert enriched["risk_score"] > baseline["risk_score"]


def test_virustotal_client_does_not_accept_invalid_ip():
    client = VirusTotalClient("test-api-key", session=FakeSession([]))
    assert client.fetch_ip_report("not-an-ip")["status"] == "invalid_ip"
    assert client.session.calls == []
    assert VirusTotalClient.is_global_ip("8.8.8.8") is True
    assert VirusTotalClient.is_global_ip("203.0.113.10") is False

def test_reports_create_json_csv_and_png_files(tmp_path):
    threats = analyze_events(
        [make_event("203.0.113.10", "CVE-2021-44228 exploit")],
        {"CVE-2021-44228": {"cvss_score": 10.0, "source": "vulners_api"}},
    )
    paths_report, written = generate_reports(threats, tmp_path, "both", {"test": True})
    assert paths_report["summary"]["total_threat_groups"] == 1
    for filename in ("threat_report.json", "threat_report.csv", "top_source_ips.png", "risk_distribution.png"):
        assert (tmp_path / filename).is_file()
    assert len(written) == 4
