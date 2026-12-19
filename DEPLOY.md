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
| `DATABASE_URL` | — | PostgreSQL connection string. **Set this for production** — accounts, activity and threats then persist across restarts and across instances. Tables are created and demo threats seeded automatically on first start. |
| `DATABASE_SSL` | (ssl on) | Set to `disable` for a non-TLS connection (e.g. a sidecar/local Postgres). Otherwise SSL is used with `rejectUnauthorized: false`, which matches most managed providers (Cloud SQL, Neon, Supabase, RDS). |
| `DATA_FILE` | `/tmp/cyberguard-db.json` | JSON store path, used **only when `DATABASE_URL` is unset**. Cloud Run's filesystem is ephemeral, so this resets on cold start — use `DATABASE_URL` for real persistence. |
| `DEMO_PASSWORD` | `CyberGuard!2026` | Password for the seeded demo account |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` | — | Send real password-reset emails (otherwise codes are logged) |
| `STATIC_DIR` | `/app/frontend/dist` (image) | Built frontend to serve |

## Notes

- **Persistence.** Set `DATABASE_URL` to a managed PostgreSQL instance
  (Cloud SQL, Neon, Supabase, RDS, …) and state is shared across all Cloud Run
  instances and survives cold starts. Without it, the JSON store is per-instance
  and resets on cold start — fine for a demo only. For Cloud SQL, add the
  connection with `--add-cloudsql-instances` and point `DATABASE_URL` at it.
- **Memory:** the ML models load into memory per request via a Python
  subprocess; 1 GiB is a comfortable floor.
- The container pre-trains the fraud models at build time, so the first
  request is fast.
