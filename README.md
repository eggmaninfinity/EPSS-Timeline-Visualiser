# EPSS Timeline Visualiser

A small web app for comparing the last 30 days of EPSS score history for one or more CVEs. It uses Chart.js for the timeline and the FIRST EPSS API's `scope=time-series` query.

## Run locally

Open `index.html` directly, or serve the directory:

```bash
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

## GitHub Pages

The app is published with GitHub Pages from the `main` branch root. It requests time-series data directly from the FIRST EPSS API in the browser.
