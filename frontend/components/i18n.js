// Traducción de los resultados dinámicos al español y escapado seguro de HTML.
// Todo dato que venga de alertas importadas, inteligencia de amenazas o del LLM
// debe pasar por escapeHtml() antes de insertarse con innerHTML.

export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const LOCALE = "es-PE";

export function formatDate(value) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return escapeHtml(value);
  return d.toLocaleString(LOCALE, { dateStyle: "short", timeStyle: "short" });
}

const SEVERITY = { critical: "CRÍTICA", high: "ALTA", medium: "MEDIA", low: "BAJA", info: "INFORMATIVA" };
const STATUS = {
  open: "ABIERTA",
  under_review: "EN REVISIÓN",
  resolved: "RESUELTA",
  false_positive: "FALSO POSITIVO",
  archived: "ARCHIVADA",
};
const REPUTATION = {
  malicious: "MALICIOSO",
  suspicious: "SOSPECHOSO",
  clean: "SIN INDICIOS MALICIOSOS",
  allowlisted: "EN LISTA DE PERMITIDOS",
  unknown: "DESCONOCIDO",
  no_data: "SIN DATOS",
  rate_limited: "LÍMITE DE CONSULTAS ALCANZADO",
  error: "ERROR",
  not_enabled: "NO HABILITADO",
};
const URGENCY = { Immediate: "INMEDIATA", High: "ALTA", Medium: "MEDIA", Low: "BAJA" };
const AGENTS = {
  CollectorAgent: "Agente Recolector",
  AnalystAgent: "Agente Analista",
  PrioritizerAgent: "Agente Priorizador",
  MitigationAdvisorAgent: "Agente Asesor de Mitigación",
  OrchestratorAgent: "Agente Orquestador",
};
const AGENT_ROLES = {
  CollectorAgent: "Extrae IoC y CVE y consulta VirusTotal, AbuseIPDB, OTX y EPSS/NVD",
  AnalystAgent: "Clasifica, mapea MITRE ATT&CK y evalúa falsos positivos (LLM o reglas)",
  PrioritizerAgent: "Calcula riesgo, confianza y prioridad",
  MitigationAdvisorAgent: "Propone recomendaciones pendientes de aprobación humana",
  OrchestratorAgent: "Coordina el flujo, controla errores y consolida los resultados",
};
const METHODS = { llm: "IA (LLM)", rules: "Reglas", fallback: "Reglas (respaldo)" };
const MODES = {
  live: "REAL",
  simulated: "SIMULADO",
  mixed: "MIXTO",
  disabled: "DESHABILITADO",
  local: "LOCAL",
  unavailable: "NO DISPONIBLE",
};
const TRACE_STATUS = {
  completed: "COMPLETADO",
  failed: "FALLIDO",
  completed_with_errors: "COMPLETADO CON ERRORES",
};
const QUERY_STATUS = {
  ok: "Correcta",
  no_data: "Sin datos",
  skipped: "Omitida",
  rate_limited: "Límite alcanzado",
  error: "Error",
};
const IOC_TYPES = { ip: "IP", domain: "DOMINIO", url: "URL", hash: "HASH", cve: "CVE" };
const DECISIONS = { approved: "APROBADA", rejected: "RECHAZADA", pending: "PENDIENTE" };
const IMPACT = { bajo: "Impacto bajo", medio: "Impacto medio", alto: "Impacto alto" };
const VERDICT_SHORT = {
  "Verdadero positivo probable": "VERDADERO POSITIVO",
  "Sospechoso o no concluyente": "NO CONCLUYENTE",
  "Probablemente benigno o falso positivo": "POSIBLE FALSO POSITIVO",
};
const EVENT_TYPES = {
  security_event: "Evento de seguridad",
  c2_communication: "Comunicación C2",
  phishing: "Phishing",
  scan: "Escaneo",
  powershell: "PowerShell",
  malware: "Malware",
  ransomware: "Ransomware",
  authentication: "Autenticación",
  network: "Red",
  email: "Correo",
  web: "Web",
  exploit: "Explotación",
  execution: "Ejecución",
  credential_access: "Acceso a credenciales",
  data_transfer: "Transferencia de datos",
  scheduled_task: "Tarea programada",
};

// Tácticas MITRE ATT&CK Enterprise (también para datos antiguos guardados en inglés)
const MITRE_TACTICS = {
  TA0043: "Reconocimiento",
  TA0042: "Desarrollo de recursos",
  TA0001: "Acceso inicial",
  TA0002: "Ejecución",
  TA0003: "Persistencia",
  TA0004: "Escalada de privilegios",
  TA0005: "Evasión de defensas",
  TA0006: "Acceso a credenciales",
  TA0007: "Descubrimiento",
  TA0008: "Movimiento lateral",
  TA0009: "Recopilación",
  TA0011: "Comando y control",
  TA0010: "Exfiltración",
  TA0040: "Impacto",
};
const MITRE_TECHNIQUES = {
  T1003: "Volcado de credenciales del sistema operativo",
  T1021: "Servicios remotos",
  T1041: "Exfiltración mediante canal C2",
  T1059: "Intérprete de comandos y scripts",
  "T1059.001": "PowerShell",
  T1068: "Explotación para escalada de privilegios",
  T1071: "Protocolo de capa de aplicación",
  T1078: "Cuentas válidas",
  T1082: "Descubrimiento de información del sistema",
  T1110: "Fuerza bruta",
  T1190: "Explotación de aplicación expuesta públicamente",
  T1204: "Ejecución por el usuario",
  T1486: "Cifrado de datos para impacto",
  T1566: "Phishing",
  T1595: "Escaneo activo",
};

const upper = (v, fallback) => String(v || fallback).toUpperCase();

export const translateSeverity = (s) => SEVERITY[(s || "info").toLowerCase()] || upper(s, "info");
export const translateStatus = (s) => STATUS[(s || "open").toLowerCase()] || upper(s, "open");
export const translateReputation = (r) => REPUTATION[(r || "unknown").toLowerCase()] || upper(r, "unknown");
export const translateUrgency = (u) => URGENCY[u] || upper(u, "BAJA");
export const translateAgent = (name) => AGENTS[name] || name || "-";
export const agentRole = (name) => AGENT_ROLES[name] || "";
export const translateMethod = (m) => METHODS[m] || "Pendiente";
export const translateMode = (m) => MODES[m] || upper(m, "-");
export const translateTraceStatus = (s) => TRACE_STATUS[s] || upper(s, "-");
export const translateQueryStatus = (s) => QUERY_STATUS[s] || s || "-";
export const translateIocType = (t) => IOC_TYPES[t] || upper(t, "-");
export const translateDecision = (d) => DECISIONS[d || "pending"] || upper(d, "pending");
export const translateImpact = (i) => IMPACT[i] || "";
export const translateVerdictShort = (v) => VERDICT_SHORT[v] || "SIN ANALIZAR";
export const translateEventType = (t) => EVENT_TYPES[t] || t || "-";

function translateMitre(value, catalog) {
  if (!value) return "";
  const match = String(value).match(/^\s*(TA\d{4}|T\d{4}(?:\.\d{3})?)\b\s*[-–:]?\s*(.*)$/i);
  if (!match) return String(value);
  const id = match[1].toUpperCase();
  return catalog[id] ? `${id} - ${catalog[id]}` : String(value);
}

export const translateTactic = (v) => translateMitre(v, MITRE_TACTICS);
export const translateTechnique = (v) => translateMitre(v, MITRE_TECHNIQUES);

// Reemplaza etiquetas de modo en inglés que puedan venir en resúmenes antiguos.
export function translateSummary(text) {
  return String(text || "")
    .replace(/\[SIMULATED\]/g, "[SIMULADO]")
    .replace(/\[LIVE\]/g, "[REAL]")
    .replace(/\[MIXED\]/g, "[MIXTO]")
    .replace(/\(Simulated\)/g, "(Simulado)")
    .replace(/\(Prepared\)/g, "(Preparado)");
}
