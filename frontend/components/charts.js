const chartInstances = {};

const donutCenterPlugin = {
  id: "donutCenterText",
  afterDraw(chart) {
    if (chart.config.type !== "doughnut") return;
    const { ctx, chartArea } = chart;
    if (!chartArea) return;
    const total = (chart.data.datasets?.[0]?.data || []).reduce((acc, v) => acc + Number(v || 0), 0);
    const centerX = (chartArea.left + chartArea.right) / 2;
    const centerY = (chartArea.top + chartArea.bottom) / 2;

    ctx.save();
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillStyle = "#0f172a";
    ctx.font = "700 20px Inter, system-ui, -apple-system, sans-serif";
    ctx.fillText(String(total), centerX, centerY - 6);

    ctx.fillStyle = "#475569";
    ctx.font = "500 11px Inter, system-ui, -apple-system, sans-serif";
    ctx.fillText("Total", centerX, centerY + 12);
    ctx.restore();
  },
};

export function renderDonutChart(canvasId, labels, data, colors) {
  const ctx = document.getElementById(canvasId);
  if (!ctx || typeof Chart === "undefined") return;
  if (chartInstances[canvasId]) chartInstances[canvasId].destroy();

  const labelsWithCounts = labels.map((label, idx) => `${label} (${Number(data[idx] || 0)})`);

  chartInstances[canvasId] = new Chart(ctx, {
    type: "doughnut",
    plugins: [donutCenterPlugin],
    data: {
      labels: labelsWithCounts,
      datasets: [
        {
          data,
          backgroundColor: colors,
          borderWidth: 2,
          borderColor: "#ffffff",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "64%",
      plugins: {
        legend: {
          position: "right",
          labels: {
            boxWidth: 12,
            padding: 12,
            color: "#334155",
            font: { size: 12, family: "Inter, system-ui, -apple-system, sans-serif" },
          },
        },
      },
    },
  });
}

export function renderBarChart(canvasId, labels, data, color = "#2563eb") {
  const ctx = document.getElementById(canvasId);
  if (!ctx || typeof Chart === "undefined") return;
  if (chartInstances[canvasId]) chartInstances[canvasId].destroy();

  chartInstances[canvasId] = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Alertas",
          data,
          backgroundColor: color,
          borderRadius: 6,
          barThickness: 18,
        },
      ],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: {
        padding: { left: 4, right: 12, top: 4, bottom: 4 },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title(items) {
              const idx = items?.[0]?.dataIndex;
              return idx !== undefined ? labels[idx] : "";
            },
          },
        },
      },
      scales: {
        x: {
          beginAtZero: true,
          ticks: { precision: 0, stepSize: 1, color: "#475569", font: { size: 11 } },
          grid: { color: "#f1f5f9" },
        },
        y: {
          ticks: {
            autoSkip: false,
            padding: 6,
            color: "#334155",
            font: { size: 12, family: "Inter, system-ui, -apple-system, sans-serif" },
            callback(value) {
              const raw = String(this.getLabelForValue(value) || "");
              return raw.length > 28 ? `${raw.slice(0, 27)}…` : raw;
            },
          },
          grid: { display: false },
        },
      },
    },
  });
}
