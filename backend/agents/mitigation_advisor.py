"""Mitigation Advisor Agent: Generates non-destructive, actionable SOC containment & remediation recommendations."""
import time
from typing import Any, Dict, List


class MitigationAdvisorAgent:
    """Produces prioritized mitigation recommendations without executing any real-world actions."""

    name = "MitigationAdvisorAgent"

    def run(
        self,
        alert: Dict[str, Any],
        collector_result: Dict[str, Any],
        analyst_result: Dict[str, Any],
        prioritizer_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        recs: List[Dict[str, str]] = []
        classification = analyst_result.get("classification", "").lower()
        priority = prioritizer_result.get("priority", "P4")
        iocs = collector_result.get("iocs", [])
        malicious_ips = [i["ioc_value"] for i in iocs if i["ioc_type"] == "ip" and i["reputation"] in ("malicious", "suspicious")]
        malicious_domains = [i["ioc_value"] for i in iocs if i["ioc_type"] in ("domain", "url") and i["reputation"] in ("malicious", "suspicious")]

        if priority in ("P1", "P2") and alert.get("hostname"):
            recs.append(
                {
                    "action_title": f"Isolate Endpoint {alert['hostname']} (Recommended)",
                    "category": "Containment",
                    "urgency": "Immediate" if priority == "P1" else "High",
                    "description": f"Quarantine host {alert['hostname']} via EDR to prevent lateral movement while preserving volatile memory.",
                    "automated_note": "Advisory only — no automated isolation executed.",
                }
            )

        if malicious_ips:
            recs.append(
                {
                    "action_title": "Block Malicious IP(s) at Perimeter Firewall",
                    "category": "Network",
                    "urgency": "High",
                    "description": f"Add outbound/inbound deny rules for: {', '.join(malicious_ips[:5])}.",
                    "automated_note": "Advisory only — firewall rules not modified.",
                }
            )

        if malicious_domains:
            recs.append(
                {
                    "action_title": "Sinkhole / Block Malicious Domain(s) in DNS",
                    "category": "Network",
                    "urgency": "High",
                    "description": f"Block DNS resolution and proxy access for: {', '.join(malicious_domains[:5])}.",
                    "automated_note": "Advisory only — DNS policy not modified.",
                }
            )

        if "phishing" in classification:
            recs.append(
                {
                    "action_title": "Purge Phishing Email & Reset User Credentials",
                    "category": "Identity",
                    "urgency": "High",
                    "description": f"Search mail gateway for similar subject/sender and revoke active sessions for {alert.get('username') or 'affected user'}.",
                    "automated_note": "Advisory only — no mailbox or IAM changes executed.",
                }
            )
        elif "brute" in classification:
            recs.append(
                {
                    "action_title": "Enforce MFA & Temporary Account Lockout",
                    "category": "Identity",
                    "urgency": "Medium",
                    "description": f"Review authentication logs for {alert.get('username') or 'target account'} and enforce step-up MFA.",
                    "automated_note": "Advisory only — IAM policy not modified.",
                }
            )

        if not recs:
            recs.append(
                {
                    "action_title": "Monitor & Document in SOC Case",
                    "category": "Triage",
                    "urgency": "Low",
                    "description": "Continue passive monitoring for 24h and correlate with related host/network telemetry.",
                    "automated_note": "Advisory only — no automated action taken.",
                }
            )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": 0.93,
            "summary": f"Generated {len(recs)} non-destructive mitigation recommendation(s).",
            "recommendations": recs,
        }
