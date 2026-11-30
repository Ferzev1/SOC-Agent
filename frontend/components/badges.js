
const SEVERITY_LABELS = {
  critical: "CRÍTICA",
  high: "ALTA",
  medium: "MEDIA",
  low: "BAJA",
  info: "INFORMATIVA",
};

const STATUS_LABELS = {
  open: "ABIERTA",
  under_review: "EN REVISIÓN",
  resolved: "RESUELTA",
  archived: "ARCHIVADA",
};

const REPUTATION_LABELS = {
  malicious: "MALICIOSO",
  suspicious: "SOSPECHOSO",
  clean: "SIN INDICIOS MALICIOSOS",
  unknown: "DESCONOCIDO",
  no_data: "SIN DATOS",
  rate_limited: "LÍMITE DE CONSULTAS ALCANZADO",
  error: "ERROR",
};

const URGENCY_LABELS = {
  Immediate: "INMEDIATA",
  High: "ALTA",
  Medium: "MEDIA",
  Low: "BAJA",
};

export function translateSeverity(sev) {
  const s = (sev || "info").toLowerCase();
  return SEVERITY_LABELS[s] || s.toUpperCase();
}

export function translateStatus(status) {
  const st = (status || "open").toLowerCase();
  return STATUS_LABELS[st] || st.toUpperCase();
}

export function translateReputation(rep) {
  const r = (rep || "unknown").toLowerCase();
  return REPUTATION_LABELS[r] || r.toUpperCase();
}

export function translateUrgency(urg) {
  return URGENCY_LABELS[urg] || (urg || "BAJA").toUpperCase();
}

export function severityBadge(sev) {
  const s = (sev || "info").toLowerCase();

  return `
    <span class="badge sev-${s}">
      ${translateSeverity(s)}
    </span>
  `;
}

export function statusBadge(status) {
  const st = (status || "open").toLowerCase();

  return `
    <span class="badge status-${st}">
      ${translateStatus(st)}
    </span>
  `;
}

export function priorityBadge(priority) {
  const p = (priority || "P4").toUpperCase();

  const cls =
    p === "P1" ? "sev-critical" :
      p === "P2" ? "sev-high" :
        p === "P3" ? "sev-medium" :
          "sev-info";

  return `<span class="badge ${cls}">${p}</span>`;
}
