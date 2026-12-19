# Deploying CyberGuard AI

The app ships as a single container: the Express API serves the built React
frontend and runs the Python fraud-scoring models. It listens on `$PORT`
(default `8080`), so it runs on Cloud Run, Render, Fly.io, Railway, or any
Docker host.

## Google Cloud Run (recommended)

This repo already has a Cloud Run continuous-deployment trigger. With the
`Dockerfile` now in place, a push to `main` builds and deploys automatically.

To deploy manually from the repo root:

```bash
gcloud run deploy cyberguardai \
  --source . \
  --region europe-west1 \
  --allow-unauthenticated \
  --port 8080 \
  --memory 1Gi
```

`cloudbuild.yaml` is included for a build-push-deploy pipeline; adjust the
`_SERVICE`, `_REGION` and `_REPO` substitutions to match your project.

## Any Docker host

```bash
docker build -t cyberguardai .
docker run -p 8080:8080 cyberguardai
# open http://localhost:8080
```

## Configuration (environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` (image) | Port to listen on |
| `DATA_FILE` | `/tmp/cyberguard-db.json` | JSON store path. Cloud Run's filesystem is ephemeral — mount a volume or point this at a database-backed path for persistence. |
| `DEMO_PASSWORD` | `CyberGuard!2026` | Password for the seeded demo account |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` | — | Send real password-reset emails (otherwise codes are logged) |
| `STATIC_DIR` | `/app/frontend/dist` (image) | Built frontend to serve |

## Notes

- **State is per-instance.** The JSON store is not shared across Cloud Run
  instances and resets on cold start. Fine for a demo; back it with a real
  database for production use.
- **Memory:** the ML models load into memory per request via a Python
  subprocess; 1 GiB is a comfortable floor.
- The container pre-trains the fraud models at build time, so the first
  request is fast.
