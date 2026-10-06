# CTI Pipeline — dashboard UI

React 19 + Vite 8 single-page app for the CTI Pipeline. It talks only to the
FastAPI backend under `/api`; see the [root README](../README.md) for the
system as a whole.

## Running

The easiest path is Docker from the repo root — no local Node needed:

```bash
make dev     # Vite with hot reload on http://localhost:5173, API on :8000
```

Edits under `ui/src/` reload in the browser immediately. `node_modules` lives
in a Docker volume, separate from any host install.

**Native** (needs Node **22**, see `.nvmrc`; the backend must be running on
:8000):

```bash
nvm use
npm install
npm run dev
```

`/api` requests are proxied to `http://localhost:8000`, or to
`$VITE_API_PROXY` when set (the dev compose sets it to `http://web:8000`).

## Building

```bash
npm run build    # → dist/, which the backend serves on :8000
```

The Docker image runs this build itself, so you only need it for a native
production-style run. `dist/` is git-ignored; without it the backend serves
only the API (use the Vite dev server for the UI).

## Layout

- `src/api.js` — `useApi` hook + `getJson`/`sendJson`: every request to the
  backend goes through here; failures surface via `components/ApiError.jsx`
- `src/App.jsx` — shell, tab routing, shared filter state
- `src/components/` — one view per tab (`FeedView`, `DashboardView`,
  `CvesView`, `FeedsView`, `IncidentsView`, `SourcesView`, `OpsView`,
  `HelpView`) plus shared pieces (`ArticleCard`, `ArticleDetail`, `FilterBar`,
  `Tags`, …)

## Lint

```bash
npm run lint
```
