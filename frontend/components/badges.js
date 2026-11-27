export function severityBadge(sev) {
  const s = (sev || "info").toLowerCase();
  return `<span class="badge sev-${s}">${s}</span>`;
}

export function statusBadge(status) {
  const st = (status || "open").toLowerCase();
  const labels = {
    open: "Open",
    under_review: "Under Review",
    resolved: "Resolved",
    archived: "Archived",
  };
  return `<span class="badge status-${st}">${labels[st] || st}</span>`;
}

export function priorityBadge(priority) {
  const p = (priority || "P4").toUpperCase();
  const cls = p === "P1" ? "sev-critical" : p === "P2" ? "sev-high" : p === "P3" ? "sev-medium" : "sev-info";
  return `<span class="badge ${cls}">${p}</span>`;
}
