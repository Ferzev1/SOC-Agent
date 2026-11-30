
import { renderDonutChart, renderBarChart } from "../components/charts.js";

export async function renderDashboard(container) {
  const res = await fetch("/api/dashboard/metrics");
  const data = await res.json();
  const s = data.summary;

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Total de alertas</div>
        <div class="kpi-value">${s.total_alerts}</div>
        <div class="kpi-sub">
          ${s.analyzed_alerts} analizadas · ${s.pending_alerts} pendientes
        </div>
      </div>

      <div class="card">
        <div class="kpi-label">Riesgo promedio</div>
        <div class="kpi-value" style="color:${s.avg_risk_score >= 65 ? "var(--sev-critical)" : "var(--text-primary)"}">
          ${s.avg_risk_score}/100
        </div>
        <div class="kpi-sub">Escala cuantitativa de priorización</div>
      </div>

      <div class="card">
        <div class="kpi-label">Confianza promedio</div>
        <div class="kpi-value">${s.avg_confidence_pct}%</div>
        <div class="kpi-sub">Calidad de la evidencia multiagente</div>
      </div>

      <div class="card">
        <div class="kpi-label">Tiempo promedio</div>
        <div class="kpi-value">${s.avg_duration_ms} ms</div>
        <div class="kpi-sub">Tiempo de análisis por alerta</div>
      </div>
    </div>

    <div class="charts-grid">
      <div class="card">
        <div class="card-title">Distribución por severidad</div>
        <div class="chart-box">
          <canvas id="chart-severity"></canvas>
        </div>
      </div>

      <div class="card">
        <div class="card-title">Estado de las alertas</div>
        <div class="chart-box">
          <canvas id="chart-status"></canvas>
        </div>
      </div>

      <div class="card">
        <div class="card-title">Principales clasificaciones</div>
        <div class="chart-box">
          <canvas id="chart-class"></canvas>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        Evaluación de la colaboración multiagente (tiempo y calidad)
      </div>

      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Agente</th>
              <th>Ejecuciones</th>
              <th>Tiempo promedio (ms)</th>
              <th>Calidad promedio</th>
            </tr>
          </thead>

          <tbody>
            ${data.agent_performance.length
      ? data.agent_performance
        .map(
          (a) => `
                  <tr>
                    <td><strong>${a.agent_name}</strong></td>
                    <td>${a.executions}</td>
                    <td>${a.avg_duration_ms} ms</td>
                    <td>
                      <span class="badge status-resolved">
                        ${a.avg_quality_pct}%
                      </span>
                    </td>
                  </tr>`
        )
        .join("")
      : `
                  <tr>
                    <td colspan="4" style="color:var(--text-muted);text-align:center;">
                      Todavía no hay ejecuciones registradas.
                      Importa alertas y ejecuta el análisis para visualizar los resultados.
                    </td>
                  </tr>
                `
    }
          </tbody>
        </table>
      </div>
    </div>
  `;

  const sevOrder = ["critical", "high", "medium", "low", "info"];
  const sevCounts = sevOrder.map((k) => data.by_severity[k] || 0);

  renderDonutChart(
    "chart-severity",
    ["Crítica", "Alta", "Media", "Baja", "Informativa"],
    sevCounts,
    ["#dc2626", "#ea580c", "#d97706", "#2563eb", "#64748b"]
  );

  const stKeys = ["open", "under_review", "resolved", "archived"];
  const stCounts = stKeys.map((k) => data.by_status[k] || 0);

  renderDonutChart(
    "chart-status",
    ["Abierta", "En revisión", "Resuelta", "Archivada"],
    stCounts,
    ["#2563eb", "#d97706", "#16a34a", "#64748b"]
  );

  renderBarChart(
    "chart-class",
    data.top_classifications.map((c) => c.label.slice(0, 22)),
    data.top_classifications.map((c) => c.count)
  );
}
