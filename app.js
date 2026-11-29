const EPSS_API = "https://api.first.org/data/v1/epss";
const CVE_API = "https://cveawg.mitre.org/api/cve";
const CVE_PATTERN = /^CVE-[0-9]{4}-[0-9]{4,}$/i;

const form = document.querySelector("#cve-form");
const input = document.querySelector("#cve-input");
const submitButton = document.querySelector("#submit-button");
const status = document.querySelector("#status");
const chartSection = document.querySelector("#chart-section");
const tableSection = document.querySelector("#table-section");
const chartRange = document.querySelector("#chart-range");
const latestTbody = document.querySelector("#latest-tbody");
const yAxisScale = document.querySelector("#y-axis-scale");

let chart;
let currentRows;
let currentTitles;

// Draw a subtle but clear horizontal threshold at EPSS 10%.
const thresholdLinePlugin = {
  id: "thresholdLine",
  afterDraw(chartInstance) {
    const yScale = chartInstance.scales.y;
    if (!yScale) return;

    const y = yScale.getPixelForValue(0.1);
    const { left, right } = chartInstance.chartArea;
    const ctx = chartInstance.ctx;

    ctx.save();
    ctx.beginPath();
    ctx.setLineDash([6, 4]);
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "rgba(217, 119, 6, 0.75)";
    ctx.moveTo(left, y);
    ctx.lineTo(right, y);
    ctx.stroke();
    ctx.restore();
  }
};

function parseCves(raw) {
  return [...new Set(raw
    .split(/[,\s]+/)
    .map((value) => value.trim().toUpperCase())
    .filter(Boolean))];
}

function setStatus(message = "", isError = false) {
  status.textContent = message;
  status.classList.toggle("error", isError);
}

async function fetchEpssHistory(cves) {
  const params = new URLSearchParams({
    cve: cves.join(","),
    scope: "time-series"
  });
  const response = await fetch(`${EPSS_API}?${params.toString()}`);
  if (!response.ok) throw new Error(`EPSS API returned ${response.status}`);
  return response.json();
}

async function fetchCveTitles(cves) {
  const results = await Promise.all(cves.map(async (cve) => {
    try {
      const response = await fetch(`${CVE_API}/${encodeURIComponent(cve)}`);
      if (!response.ok) return [cve, null];
      const record = await response.json();
      const title = record.containers?.cna?.title;
      return [cve, typeof title === "string" && title.trim() ? title.trim() : null];
    } catch (error) {
      console.warn(`Could not load MITRE title for ${cve}:`, error);
      return [cve, null];
    }
  }));
  return new Map(results);
}

// The time-series scope can return one record per date or a per-CVE record
// containing a nested time-series array. Normalize both forms for the chart.
function extractHistoryPoints(payload) {
  const points = [];
  const records = Array.isArray(payload.data) ? payload.data : [];

  for (const record of records) {
    const cve = String(record.cve || "").toUpperCase();
    const series = record["time-series"] ?? record.time_series ?? record.timeSeries;

    if (Array.isArray(series)) {
      for (const point of series) {
        points.push({ ...point, cve: point.cve || cve });
      }
    } else if (series && typeof series === "object") {
      for (const [date, value] of Object.entries(series)) {
        if (value && typeof value === "object") {
          points.push({ ...value, date: value.date || date, cve: value.cve || cve });
        } else {
          points.push({ date, epss: value, cve });
        }
      }
    } else if (record.date) {
      points.push(record);
    }
  }

  return points.filter((point) => point.date && point.epss != null);
}

function formatDate(date) {
  return new Intl.DateTimeFormat("en", { year: "numeric", month: "short", day: "numeric" }).format(date);
}

function formatPercent(value) {
  return `${(Number(value) * 100).toFixed(2)}%`;
}

function cveLabel(cve, titles) {
  const title = titles.get(cve);
  return title ? `${cve} — ${title}` : cve;
}

function renderChart(rows, titles) {
  const dateSet = new Set();
  const cveDates = new Map();
  const scaleType = yAxisScale.value;

  for (const cve of rows.keys()) {
    cveDates.set(cve, new Map());
  }

  for (const [cve, history] of rows) {
    for (const point of history) {
      dateSet.add(point.date);
      cveDates.get(cve).set(point.date, Number(point.epss));
    }
  }

  const dates = [...dateSet].sort();
  const colours = ["#265dd4", "#dc5a70", "#0f9d78", "#8b5cf6", "#d97706", "#0891b2"];

  const datasets = [...rows.keys()].map((cve, index) => ({
    label: cveLabel(cve, titles),
    // Zero has no finite position on a logarithmic axis, so omit those points
    // in log mode while retaining them in the source data and latest-scores table.
    data: dates.map((date) => {
      const value = cveDates.get(cve).get(date);
      return scaleType === "logarithmic" && value === 0 ? null : (value ?? null);
    }),
    borderColor: colours[index % colours.length],
    backgroundColor: colours[index % colours.length],
    borderWidth: 2,
    pointRadius: 3,
    pointHoverRadius: 6,
    spanGaps: true,
    tension: 0.15
  }));

  if (chart) chart.destroy();

  const tickOptions = {
    callback: (value) => `${(Number(value) * 100).toFixed(2).replace(/\.00$/, "")}%`
  };
  if (scaleType === "linear") {
    tickOptions.stepSize = 0.2;
    tickOptions.autoSkip = false;
    tickOptions.includeBounds = true;
  }

  chart = new Chart(document.querySelector("#epss-chart"), {
    type: "line",
    data: {
      labels: dates.map((date) => formatDate(new Date(`${date}T00:00:00`))),
      datasets
    },
    plugins: [thresholdLinePlugin],
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "nearest", intersect: false },
      plugins: {
        legend: { position: "bottom" },
        tooltip: {
          callbacks: {
            label(context) {
              return `${context.dataset.label}: ${formatPercent(context.parsed.y)}`;
            }
          }
        }
      },
      scales: {
        y: {
          type: scaleType,
          min: scaleType === "logarithmic" ? 0.0001 : 0,
          max: 1,
          ticks: tickOptions
        }
      }
    }
  });

  chartSection.hidden = false;
  chartRange.textContent = dates.length
    ? `Last 30 days · ${dates.length} daily points · ${formatDate(new Date(`${dates[0]}T00:00:00`))} – ${formatDate(new Date(`${dates.at(-1)}T00:00:00`))}`
    : "Last 30 days";
}

function renderLatest(rows, titles) {
  latestTbody.replaceChildren();

  for (const [cve, history] of rows) {
    const latest = history.at(-1);
    if (!latest) continue;

    const row = document.createElement("tr");
    const values = [
      cve,
      titles.get(cve) || "Title unavailable from CVE.org",
      formatPercent(latest.epss),
      formatPercent(latest.percentile),
      formatDate(new Date(`${latest.date}T00:00:00`))
    ];
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    latestTbody.append(row);
  }

  tableSection.hidden = latestTbody.children.length === 0;
}

yAxisScale.addEventListener("change", () => {
  if (currentRows && currentTitles) renderChart(currentRows, currentTitles);
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const cves = parseCves(input.value);
  if (!cves.length) {
    setStatus("Enter at least one CVE ID.", true);
    input.focus();
    return;
  }

  const invalid = cves.filter((cve) => !CVE_PATTERN.test(cve));
  if (invalid.length) {
    setStatus(`Invalid CVE ID${invalid.length > 1 ? "s" : ""}: ${invalid.join(", ")}. Use CVE-YYYY-NNNN format.`, true);
    input.focus();
    return;
  }

  submitButton.disabled = true;
  setStatus(`Fetching EPSS history and CVE titles for ${cves.length} CVE${cves.length > 1 ? "s" : ""}…`);

  try {
    const [payload, titles] = await Promise.all([
      fetchEpssHistory(cves),
      fetchCveTitles(cves)
    ]);
    const data = extractHistoryPoints(payload);

    if (!data.length) {
      chartSection.hidden = true;
      tableSection.hidden = true;
      setStatus("The API returned no time-series points for those CVE IDs.", true);
      return;
    }

    const rows = new Map(cves.map((cve) => [cve, []]));
    for (const point of data) {
      const cve = String(point.cve || "").toUpperCase();
      if (!rows.has(cve)) continue;
      rows.get(cve).push({
        date: point.date,
        epss: point.epss,
        percentile: point.percentile
      });
    }

    for (const history of rows.values()) {
      history.sort((a, b) => a.date.localeCompare(b.date));
    }

    for (const cve of [...rows.keys()]) {
      if (!rows.get(cve).length) rows.delete(cve);
    }

    if (!rows.size) {
      chartSection.hidden = true;
      tableSection.hidden = true;
      setStatus("The API returned time-series data, but no points matched the requested CVE IDs.", true);
      return;
    }

    currentRows = rows;
    currentTitles = titles;
    renderChart(rows, titles);
    renderLatest(rows, titles);

    const pointCount = [...rows.values()].reduce((total, history) => total + history.length, 0);
    const titledCount = [...rows.keys()].filter((cve) => titles.has(cve)).length;
    const titleMessage = titledCount < rows.size ? " Some CVE titles were unavailable." : "";
    setStatus(`Showing ${pointCount} daily time-series points across ${rows.size} CVE${rows.size === 1 ? "" : "s"}.${titleMessage}`);
  } catch (error) {
    chartSection.hidden = true;
    tableSection.hidden = true;
    setStatus(`Could not load EPSS data: ${error.message}`, true);
  } finally {
    submitButton.disabled = false;
  }
});
