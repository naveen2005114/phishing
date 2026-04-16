document.addEventListener("DOMContentLoaded", () => {
  const canvas = document.getElementById("bar-chart");
  if (!canvas || typeof Chart === "undefined") return;

  const ctx = canvas.getContext("2d");

  const labels = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const phishing   = [54, 72, 61, 87, 95, 43, 38];
  const suspicious = [90, 110, 98, 143, 160, 88, 74];
  const safe       = [820, 940, 870, 1054, 1190, 670, 590];

  new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Safe",
          data: safe,
          backgroundColor: "rgba(52,199,123,0.6)",
          borderRadius: 4,
        },
        {
          label: "Suspicious",
          data: suspicious,
          backgroundColor: "rgba(245,166,35,0.6)",
          borderRadius: 4,
        },
        {
          label: "Phishing",
          data: phishing,
          backgroundColor: "rgba(240,82,82,0.6)",
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive:          true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: { color: "#8b90a0", font: { size: 12 } },
        },
      },
      scales: {
        x: {
          stacked: true,
          ticks:   { color: "#8b90a0" },
          grid:    { color: "rgba(255,255,255,0.05)" },
        },
        y: {
          stacked: true,
          ticks:   { color: "#8b90a0" },
          grid:    { color: "rgba(255,255,255,0.05)" },
        },
      },
    },
  });
});