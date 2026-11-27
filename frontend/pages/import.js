export function renderImportPage(container, { onImported, showToast }) {
  container.innerHTML = `
    <div class="card" style="max-width:680px;">
      <div class="card-title">Importar Alertas SOC (JSON / CSV)</div>
      <p style="color:var(--text-secondary);margin-bottom:16px;">
        Sube archivos de logs o alertas exportadas desde SIEM/EDR/Firewall. Se almacenarán en SQLite y quedarán listas para triage individual o masivo.
      </p>

      <div id="dropzone" class="dropzone">
        <div style="font-size:28px;margin-bottom:8px;">📥</div>
        <div style="font-weight:600;margin-bottom:4px;">Haz clic para seleccionar un archivo .json o .csv</div>
        <div style="font-size:12px;color:var(--text-muted);">o arrastra y suelta aquí</div>
        <input id="file-input" type="file" accept=".json,.csv" style="display:none;" />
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
    resultBox.innerHTML = `<div style="color:var(--text-muted);">Importando ${file.name}...</div>`;

    const res = await fetch("/api/alerts/import", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) {
      resultBox.innerHTML = `<div class="evidence-item" style="border-left-color:var(--sev-critical);">Error: ${data.detail || "No se pudo importar"}</div>`;
      return;
    }

    showToast(`Importadas ${data.imported_count} alertas desde ${data.filename}`);
    resultBox.innerHTML = `
      <div class="section-box" style="border-left:3px solid var(--success);">
        <strong>Importación completada</strong><br/>
        Archivo: ${data.filename} (${data.file_type.toUpperCase()}) · Batch: <code>${data.batch_id}</code> · Alertas: <strong>${data.imported_count}</strong>
      </div>
    `;
    onImported();
  };

  dropzone.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", (e) => uploadFile(e.target.files[0]));
  dropzone.addEventListener("dragover", (e) => e.preventDefault());
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files.length) uploadFile(e.dataTransfer.files[0]);
  });
}
