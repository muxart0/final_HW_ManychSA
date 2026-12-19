"""Safe, console-only response simulation."""

import logging

LOGGER = logging.getLogger(__name__)


def respond_to_threats(threats):
    """Print and record a response appropriate to each risk level.

    No firewall, router, or operating-system settings are modified.
    """
    actions = {
        "low": "logged",
        "medium": "warning_logged",
        "high": "notification_only",
        "critical": "simulated_ip_block_and_notification",
    }

    for threat in threats:
        level = threat.get("risk_level", "low")
        source_ip = threat.get("source_ip", "unknown")
        cve_id = threat.get("cve_id") or "network anomaly"
        action = actions.get(level, "logged")
        threat["response_action"] = action
        message = "Threat %s from %s: risk=%s (%.2f), occurrences=%s" % (
            cve_id, source_ip, level, float(threat.get("risk_score", 0.0)),
            threat.get("occurrences", 0),
        )

        if level == "critical":
            print("[SIMULATED BLOCK] IP %s would be blocked. No real firewall rule was changed." % source_ip)
            print("[NOTIFICATION] CRITICAL: %s" % message)
            LOGGER.critical("SIMULATED BLOCK + NOTIFICATION: %s", message)
        elif level == "high":
            print("[NOTIFICATION] HIGH: %s" % message)
            LOGGER.error("HIGH-RISK NOTIFICATION: %s", message)
        elif level == "medium":
            print("[WARNING] MEDIUM: %s" % message)
            LOGGER.warning("MEDIUM-RISK EVENT: %s", message)
        else:
            LOGGER.info("LOW-RISK EVENT: %s", message)

    return threats
