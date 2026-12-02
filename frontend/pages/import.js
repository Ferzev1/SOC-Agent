import { escapeHtml as e } from "../components/i18n.js";


export function renderImportPage(container, { onImported, showToast, apiFetch }) {
  container.innerHTML = `
    <div class="card" style="max-width:680px;">
      <div class="card-title">Importar alertas de seguridad (JSON / CSV)</div>

      <p style="color:var(--text-secondary);margin-bottom:16px;">
        Carga archivos de registros o alertas exportadas desde herramientas
        SIEM, EDR o firewalls. Los datos se almacenarán en SQLite y quedarán
        disponibles para su análisis individual o masivo.
      </p>

      <div id="dropzone" class="dropzone">
        <div style="font-size:28px;margin-bottom:8px;">📥</div>

        <div style="font-weight:600;margin-bottom:4px;">
          Haz clic para seleccionar un archivo .json o .csv
        </div>

        <div style="font-size:12px;color:var(--text-muted);">
          O arrastra y suelta el archivo aquí
        </div>

        <input
          id="file-input"
          type="file"
          accept=".json,.csv"
          style="display:none;"
        />
      </div>

      <div id="import-result" style="margin-top:16px;"></div>
    </div>
  `;

  const dropzone = container.querySelector("#dropzone");
  const fileInput = container.querySelector("#file-input");
  const resultBox = container.querySelector("#import-result");

  const uploadFile = async (file) => {
    if (!file) return;

    const form = new FormData();
    form.append("file", file);

    resultBox.innerHTML = `
      <div style="color:var(--text-muted);">
        Importando archivo ${e(file.name)}...
      </div>
    `;

    const res = await apiFetch("/api/alerts/import", {
      method: "POST",
      body: form
    });
    if (!res) return;

    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }

    if (!res.ok) {
      resultBox.innerHTML = `
        <div class="evidence-item"
          style="border-left-color:var(--sev-critical);">
          Error de importación: ${e(typeof data.detail === "string" ? data.detail : "No se pudo importar el archivo.")}
        </div>
      `;
      return;
    }

    showToast(
      `Se importaron ${data.imported_count} alertas desde ${data.filename}`
    );

    resultBox.innerHTML = `
      <div class="section-box" style="border-left:3px solid var(--success);">
        <strong>Importación completada correctamente</strong><br/>
        Archivo: ${e(data.filename)}
        (${e(String(data.file_type).toUpperCase())}) ·
        Lote: <code>${e(data.batch_id)}</code> ·
        Alertas importadas: <strong>${Number(data.imported_count)}</strong><br/>
        <span style="font-size:12px;color:var(--text-muted);">Usa «Analizar alertas pendientes» para ejecutar los 5 agentes.</span>
      </div>
    `;

    onImported();
  };

  dropzone.addEventListener("click", () => fileInput.click());

  fileInput.addEventListener("change", (e) => {
    uploadFile(e.target.files[0]);
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
  });

  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();

    if (e.dataTransfer.files.length) {
      uploadFile(e.dataTransfer.files[0]);
    }
  });
}
