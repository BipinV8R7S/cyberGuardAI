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

## Cloud Run with a persistent database (recommended for production)

The simplest persistent setup is a free serverless Postgres (e.g.
[Neon](https://neon.tech)) with the connection string stored in Secret
Manager, so the password never lands in a command history, a file, or the
service config.

1. **Create the database.** Sign up for a free Postgres (Neon, Supabase, …)
   and copy its connection string. It looks like:

   ```
   postgres://USER:PASSWORD@ep-xxx.region.aws.neon.tech/dbname?sslmode=require
   ```

   The app's default SSL mode (`rejectUnauthorized: false`) works with these
   providers as-is, so leave `DATABASE_SSL` unset.

2. **Store it as a secret** (the value is read from stdin, not the argument
   list, so it stays out of your shell history):

   ```bash
   printf '%s' 'postgres://USER:PASSWORD@ep-xxx.region.aws.neon.tech/dbname?sslmode=require' \
     | gcloud secrets create cyberguard-db-url --data-file=-
   ```

   To rotate it later, add a new version:

   ```bash
   printf '%s' 'postgres://NEW_CONNECTION_STRING' \
     | gcloud secrets versions add cyberguard-db-url --data-file=-
   ```

3. **Grant the Cloud Run runtime service account access** to the secret
   (replace `PROJECT_NUMBER`):

   ```bash
   gcloud secrets add-iam-policy-binding cyberguard-db-url \
     --member="serviceAccount:PROJECT_NUMBER-compute@developer.gserviceaccount.com" \
     --role="roles/secretmanager.secretAccessor"
   ```

4. **Deploy, injecting the secret as `DATABASE_URL`:**

   ```bash
   gcloud run deploy cyberguardai \
     --source . \
     --region europe-west1 \
     --allow-unauthenticated \
     --port 8080 \
     --memory 1Gi \
     --set-secrets=DATABASE_URL=cyberguard-db-url:latest
   ```

On first boot the backend creates its tables and seeds the demo threats;
after that every account, activity record and threat persists across restarts
and across instances.

> **Cloud SQL alternative:** create a Postgres instance, store its connection
> string the same way, and add `--add-cloudsql-instances=PROJECT:REGION:INSTANCE`
> to the deploy command. Cloud SQL has no free tier, so Neon/Supabase is the
> cheaper choice for a demo.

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
| `RANSOMWARE_LIVE_API_KEY` | — | Free key from ransomware.live/my. Needed on Cloud Run, where the public ransomware.live API answers 404; powers the globe hotspots and ransomware panels |
| `ABUSECH_AUTH_KEY` | — | Free key from auth.abuse.ch; enables the New Malware panel and IOC counts (ThreatFox, MalwareBazaar, URLhaus) |
| `CLOUDFLARE_API_TOKEN` | — | Free Cloudflare API token with the **Account › Radar › Read** permission (dash.cloudflare.com/profile/api-tokens). Adds the orange web-attack and violet DDoS arcs, the Attack Corridors panel and mobile/Internet outages |
| `STATIC_DIR` | `/app/frontend/dist` (image) | Built frontend to serve |

## Notes

- **Persistence.** Set `DATABASE_URL` to a managed PostgreSQL instance
  (Cloud SQL, Neon, Supabase, RDS, …) and state is shared across all Cloud Run
  instances and survives cold starts. Without it, the JSON store is per-instance
  and resets on cold start — fine for a demo only. For Cloud SQL, add the
  connection with `--add-cloudsql-instances` and point `DATABASE_URL` at it.
- **Memory:** each instance keeps one Python worker (`predict.py --serve`)
  with the models loaded, started when the server boots, so scoring takes
  milliseconds rather than paying Python and model startup on every request.
  1 GiB is a comfortable floor.
- The container pre-trains the fraud models at build time, so the first
  request is fast.

## Keeping threat feeds fresh with no visitors

The server re-fetches each expired feed every minute (`GLOBAL_REFRESH_MS`). Cloud Run gives an
idle instance almost no CPU between requests, so also have Cloud Scheduler call
`/api/global/refresh` every 2 minutes. It refreshes only feeds whose interval has passed.

```bash
gcloud scheduler jobs create http cyberguardai-feed-refresh --location=europe-west1 --schedule="*/2 * * * *" --uri=https://cyberguardai-261968358172.europe-west1.run.app/api/global/refresh --http-method=GET
```
