const EPSS_API = "https://api.first.org/data/v1/epss";
const NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CVE_PATTERN = /^CVE-[0-9]{4}-[0-9]{4,}$/i;

const form = document.querySelector("#cve-form");
const input = document.querySelector("#cve-input");
const submitButton = document.querySelector("#submit-button");
const status = document.querySelector("#status");
const chartSection = document.querySelector("#chart-section");
const tableSection = document.querySelector("#table-section");
const chartRange = document.querySelector("#chart-range");
const latestTbody = document.querySelector("#latest-tbody");

let chart;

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

async function fetchCveDescriptions(cves) {
  if (!cves.length) return new Map();
  const params = new URLSearchParams({ cveIds: cves.join(",") });
  const response = await fetch(`${NVD_API}?${params.toString()}`);
  if (!response.ok) throw new Error(`NVD API returned ${response.status}`);

  const payload = await response.json();
  const descriptions = new Map();
  for (const item of payload.vulnerabilities || []) {
    const cve = item.cve;
    const description = cve.descriptions?.find((entry) => entry.lang === "en")?.value;
    if (cve.id && description) descriptions.set(cve.id.toUpperCase(), description);
  }
  return descriptions;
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

function cveLabel(cve, descriptions) {
  const description = descriptions.get(cve);
  return description ? `${cve} — ${description}` : cve;
}

function renderChart(rows, descriptions) {
  const dateSet = new Set();
  const cveDates = new Map();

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
    label: cveLabel(cve, descriptions),
    data: dates.map((date) => cveDates.get(cve).get(date) ?? null),
    borderColor: colours[index % colours.length],
    backgroundColor: colours[index % colours.length],
    borderWidth: 2,
    pointRadius: 3,
    pointHoverRadius: 6,
    spanGaps: true,
    tension: 0.15
  }));

  if (chart) chart.destroy();

  chart = new Chart(document.querySelector("#epss-chart"), {
    type: "line",
    data: {
      labels: dates.map((date) => formatDate(new Date(`${date}T00:00:00`))),
      datasets
    },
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
          min: 0,
          max: 1,
          bounds: "ticks",
          ticks: {
            minRotation: 0,
            maxRotation: 0,
            stepSize: 0.2,
            autoSkip: false,
            includeBounds: true,
            callback: (value) => `${(value * 100).toFixed(0)}%`
          }
        }
      }
    }
  });

  chartSection.hidden = false;
  chartRange.textContent = dates.length
    ? `Last 30 days · ${dates.length} daily points · ${formatDate(new Date(`${dates[0]}T00:00:00`))} – ${formatDate(new Date(`${dates.at(-1)}T00:00:00`))}`
    : "Last 30 days";
}

function renderLatest(rows, descriptions) {
  latestTbody.replaceChildren();

  for (const [cve, history] of rows) {
    const latest = history.at(-1);
    if (!latest) continue;

    const row = document.createElement("tr");
    const values = [
      cve,
      descriptions.get(cve) || "Description unavailable from NVD",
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
  setStatus(`Fetching EPSS history and CVE descriptions for ${cves.length} CVE${cves.length > 1 ? "s" : ""}…`);

  try {
    const [payload, descriptions] = await Promise.all([
      fetchEpssHistory(cves),
      fetchCveDescriptions(cves).catch((error) => {
        console.warn("Could not load CVE descriptions from NVD:", error);
        return new Map();
      })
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

    renderChart(rows, descriptions);
    renderLatest(rows, descriptions);

    const pointCount = [...rows.values()].reduce((total, history) => total + history.length, 0);
    const nvdCount = [...rows.keys()].filter((cve) => descriptions.has(cve)).length;
    const nvdMessage = nvdCount < rows.size ? " Some NVD descriptions were unavailable." : "";
    setStatus(`Showing ${pointCount} daily time-series points across ${rows.size} CVE${rows.size === 1 ? "" : "s"}.${nvdMessage}`);
  } catch (error) {
    chartSection.hidden = true;
    tableSection.hidden = true;
    setStatus(`Could not load EPSS data: ${error.message}`, true);
  } finally {
    submitButton.disabled = false;
  }
});
