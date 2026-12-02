import {
  escapeHtml,
  translateDecision,
  translateMethod,
  translateReputation,
  translateSeverity,
  translateStatus,
  translateTraceStatus,
  translateUrgency,
  translateVerdictShort,
} from "./i18n.js";

export { translateReputation, translateSeverity, translateStatus, translateUrgency };

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["open", "under_review", "resolved", "false_positive", "archived"];

export function severityBadge(sev) {
  const s = SEVERITIES.includes((sev || "").toLowerCase()) ? sev.toLowerCase() : "info";
  return `<span class="badge sev-${s}">${escapeHtml(translateSeverity(s))}</span>`;
}

export function statusBadge(status) {
  const st = STATUSES.includes((status || "").toLowerCase()) ? status.toLowerCase() : "open";
  return `<span class="badge status-${st}">${escapeHtml(translateStatus(st))}</span>`;
}

export function priorityBadge(priority) {
  const p = ["P1", "P2", "P3", "P4"].includes((priority || "").toUpperCase()) ? priority.toUpperCase() : "P4";
  const cls = p === "P1" ? "sev-critical" : p === "P2" ? "sev-high" : p === "P3" ? "sev-medium" : "sev-info";
  return `<span class="badge ${cls}">${p}</span>`;
}

export function reputationBadge(rep, score) {
  const cls =
    rep === "malicious" ? "sev-critical" :
      rep === "suspicious" ? "sev-medium" :
        rep === "allowlisted" || rep === "clean" ? "status-resolved" : "sev-info";
  const suffix = score !== undefined && score !== null ? ` (${Number(score)}/100)` : "";
  return `<span class="badge ${cls}">${escapeHtml(translateReputation(rep))}${suffix}</span>`;
}

export function urgencyBadge(urgency) {
  const cls =
    urgency === "Inmediata" || urgency === "Immediate" ? "sev-critical" :
      urgency === "Alta" || urgency === "High" ? "sev-high" :
        urgency === "Media" || urgency === "Medium" ? "sev-medium" : "sev-info";
  return `<span class="badge ${cls}">${escapeHtml(translateUrgency(urgency))}</span>`;
}

export function verdictBadge(verdict) {
  const cls =
    verdict === "Verdadero positivo probable" ? "sev-critical" :
      verdict === "Sospechoso o no concluyente" ? "sev-medium" :
        verdict === "Probablemente benigno o falso positivo" ? "status-resolved" : "sev-info";
  return `<span class="badge ${cls}">${escapeHtml(translateVerdictShort(verdict))}</span>`;
}

export function methodBadge(method) {
  const cls = method === "llm" ? "sev-low" : method === "fallback" ? "sev-medium" : "sev-info";
  return `<span class="badge ${cls}">${escapeHtml(translateMethod(method))}</span>`;
}

export function decisionBadge(decision) {
  const cls = decision === "approved" ? "status-resolved" : decision === "rejected" ? "sev-critical" : "status-under_review";
  return `<span class="badge ${cls}">${escapeHtml(translateDecision(decision))}</span>`;
}

export function traceStatusBadge(status) {
  const cls = status === "completed" ? "status-resolved" : status === "failed" ? "sev-critical" : "sev-medium";
  return `<span class="badge ${cls}">${escapeHtml(translateTraceStatus(status))}</span>`;
}
