# EPSS Timeline Visualiser

A small, dependency-free (except for Chart.js) web app for comparing the EPSS score history of one or more CVEs.

## Run locally

Open `index.html` directly, or serve the directory:

```bash
python3 -m http.server 8000
```

Then visit `http://localhost:8000`.

## GitHub Pages

After pushing to `main`, use **Settings → Pages** and select:

- **Source:** Deploy from a branch
- **Branch:** `main` / `(root)`

The live app uses the FIRST EPSS API in the browser.
