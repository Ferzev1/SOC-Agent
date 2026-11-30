
export async function renderHistoryPage(container) {
  const res = await fetch("/api/history?limit=100");
  const data = await res.json();

  container.innerHTML = `
    <div class="card" style="margin-bottom:18px;">
      <div class="card-title">Historial de importaciones</div>

      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>ID del lote</th>
              <th>Archivo</th>
              <th>Formato</th>
              <th>Alertas importadas</th>
              <th>Fecha de importación</th>
            </tr>
          </thead>

          <tbody>
            ${data.import_batches.length
      ? data.import_batches
        .map(
          (b) => `
                  <tr>
                    <td><code>${b.id}</code></td>
                    <td>${b.filename}</td>
                    <td>${b.file_type.toUpperCase()}</td>
                    <td>${b.total_alerts}</td>
                    <td>${new Date(b.created_at).toLocaleString("es-PE")}</td>
                  </tr>`
        )
        .join("")
      : `
                  <tr>
                    <td colspan="5"
                      style="text-align:center;color:var(--text-muted);">
                      Todavía no hay importaciones registradas.
                    </td>
                  </tr>
                `
    }
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" style="margin-bottom:18px;">
      <div class="card-title">Historial de Decisiones Humanas (RF-09)</div>
      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Alerta</th>
              <th>Recomendación</th>
              <th>Decisión</th>
              <th>Responsable</th>
              <th>Comentarios</th>
              <th>Fecha</th>
            </tr>
          </thead>
          <tbody>
            ${
              (data.human_decisions || []).length
                ? data.human_decisions
                    .map(
                      (d) => `
                  <tr>
                    <td>#${d.alert_id} · ${d.alert_title.slice(0, 30)}</td>
                    <td>${d.action_title}</td>
                    <td><span class="badge ${d.decision === "approved" ? "status-resolved" : "sev-critical"}">${d.decision === "approved" ? "APROBADA" : "RECHAZADA"}</span></td>
                    <td>@${d.analyst_username}</td>
                    <td style="font-size:12px;color:var(--text-secondary);">${d.comments || "-"}</td>
                    <td>${new Date(d.decided_at).toLocaleString()}</td>
                  </tr>`
                    )
                    .join("")
                : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">Sin decisiones humanas registradas aún.</td></tr>`
            }
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-title">Trazabilidad de la ejecución multiagente</div>

      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Alerta</th>
              <th>Agente</th>
              <th>Paso</th>
              <th>Duración</th>
              <th>Calidad</th>
              <th>Resumen</th>
            </tr>
          </thead>

          <tbody>
            ${data.agent_executions.length
      ? data.agent_executions
        .map(
          (e) => `
                  <tr>
                    <td>#${e.alert_id} · ${e.alert_title.slice(0, 36)}</td>
                    <td><strong>${e.agent_name}</strong></td>
                    <td>${e.step_order}/4</td>
                    <td>${e.duration_ms} ms</td>
                    <td>${Math.round((e.quality_score || 0) * 100)}%</td>
                    <td style="font-size:12px;color:var(--text-secondary);">
                      ${e.summary}
                    </td>
                  </tr>`
        )
        .join("")
      : `
                  <tr>
                    <td colspan="6"
                      style="text-align:center;color:var(--text-muted);">
                      Todavía no hay registros de ejecución de los agentes.
                    </td>
                  </tr>
                `
    }
          </tbody>
        </table>
      </div>
    </div>

    <div class="card" style="margin-bottom:18px;">
      <div class="card-title">Historial de Decisiones Humanas (RF-09)</div>
      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Alerta</th>
              <th>Recomendación</th>
              <th>Decisión</th>
              <th>Responsable</th>
              <th>Comentarios</th>
              <th>Fecha</th>
            </tr>
          </thead>
          <tbody>
            ${
              (data.human_decisions || []).length
                ? data.human_decisions
                    .map(
                      (d) => `
                  <tr>
                    <td>#${d.alert_id} · ${d.alert_title.slice(0, 30)}</td>
                    <td>${d.action_title}</td>
                    <td><span class="badge ${d.decision === "approved" ? "status-resolved" : "sev-critical"}">${d.decision === "approved" ? "APROBADA" : "RECHAZADA"}</span></td>
                    <td>@${d.analyst_username}</td>
                    <td style="font-size:12px;color:var(--text-secondary);">${d.comments || "-"}</td>
                    <td>${new Date(d.decided_at).toLocaleString()}</td>
                  </tr>`
                    )
                    .join("")
                : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">Sin decisiones humanas registradas aún.</td></tr>`
            }
          </tbody>
        </table>
      </div>
    </div>
  `;
}
