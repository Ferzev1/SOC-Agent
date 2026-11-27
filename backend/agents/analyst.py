"""Analyst Agent: Classifies alerts, correlates MITRE ATT&CK context, and builds key evidence."""
import time
from typing import Any, Dict, List


CLASSIFICATION_RULES = [
    ("phishing", "Phishing / Credential Harvesting", "TA0001 - Initial Access", "T1566 - Phishing"),
    ("ransomware", "Ransomware Activity", "TA0040 - Impact", "T1486 - Data Encrypted for Impact"),
    ("brute", "Brute Force / Credential Stuffing", "TA0006 - Credential Access", "T1110 - Brute Force"),
    ("powershell", "Suspicious PowerShell Execution", "TA0002 - Execution", "T1059.001 - PowerShell"),
    ("c2", "Command & Control Communication", "TA0011 - Command and Control", "T1071 - Application Layer Protocol"),
    ("beacon", "Command & Control Communication", "TA0011 - Command and Control", "T1071 - Application Layer Protocol"),
    ("exfil", "Data Exfiltration Attempt", "TA0010 - Exfiltration", "T1041 - Exfiltration Over C2 Channel"),
    ("malware", "Malware Detection / Execution", "TA0002 - Execution", "T1204 - User Execution"),
    ("trojan", "Malware Detection / Execution", "TA0002 - Execution", "T1204 - User Execution"),
    ("scan", "Reconnaissance / Port Scanning", "TA0043 - Reconnaissance", "T1595 - Active Scanning"),
    ("privilege", "Privilege Escalation", "TA0004 - Privilege Escalation", "T1068 - Exploitation for Privilege Escalation"),
]


class AnalystAgent:
    """Evaluates alert telemetry and Collector IoCs to produce classification and structured evidence."""

    name = "AnalystAgent"

    def run(self, alert: Dict[str, Any], collector_result: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        text = f"{alert.get('title', '')} {alert.get('description', '')} {alert.get('event_type', '')}".lower()

        classification = "Suspicious Security Event"
        inferred_tactic = alert.get("mitre_tactic") or "TA0007 - Discovery"
        inferred_technique = alert.get("mitre_technique") or "T1082 - System Information Discovery"

        for keyword, label, tactic, technique in CLASSIFICATION_RULES:
            if keyword in text:
                classification = label
                if not alert.get("mitre_tactic"):
                    inferred_tactic = tactic
                if not alert.get("mitre_technique"):
                    inferred_technique = technique
                break

        iocs: List[Dict[str, Any]] = collector_result.get("iocs", [])
        malicious_iocs = [i for i in iocs if i.get("reputation") == "malicious"]
        suspicious_iocs = [i for i in iocs if i.get("reputation") == "suspicious"]

        evidences: List[str] = []
        if malicious_iocs:
            vals = ", ".join(f"{i['ioc_value']} (score {i['malicious_score']})" for i in malicious_iocs[:3])
            evidences.append(f"Threat intelligence flagged {len(malicious_iocs)} malicious IoC(s): {vals}.")
        if suspicious_iocs:
            vals = ", ".join(f"{i['ioc_value']} (score {i['malicious_score']})" for i in suspicious_iocs[:3])
            evidences.append(f"Observed {len(suspicious_iocs)} suspicious IoC(s) requiring verification: {vals}.")
        if alert.get("hostname"):
            evidences.append(f"Affected endpoint identified: {alert['hostname']} (user: {alert.get('username') or 'unknown'}).")
        if alert.get("source"):
            evidences.append(f"Telemetry reported by sensor '{alert['source']}' under MITRE {inferred_tactic} / {inferred_technique}.")
        if not evidences:
            evidences.append("Alert metadata analyzed; no external malicious indicators confirmed.")

        # Determine verdict
        if malicious_iocs or alert.get("severity") in ("critical", "high"):
            verdict = "True Positive (High Likelihood)"
        elif suspicious_iocs or alert.get("severity") == "medium":
            verdict = "Suspicious - Needs Triage"
        else:
            verdict = "Likely Benign / Informational"

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        quality_score = 0.92 if evidences else 0.75

        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": quality_score,
            "summary": f"Classified as '{classification}' ({verdict}) with {len(evidences)} key evidence items.",
            "classification": classification,
            "verdict": verdict,
            "mitre_tactic": inferred_tactic,
            "mitre_technique": inferred_technique,
            "evidences": evidences,
        }
