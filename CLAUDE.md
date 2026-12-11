# Amigo Secreto

Secret Santa web app (UI in Spanish). An admin creates draws ("sorteos"), adds friends by name and email, runs the draw, and the app emails each person their match through the Gmail API. The admin can reveal who got whom ("👀 Ver quién le tocó a quién"). Status: deployed on Cloud Run and working end to end, Gmail included.

## Environment values

The repo is public, so concrete values (project, URL, bucket, accounts) are **not** stored here. They live in `.env` at the repo root, which is gitignored. Load them before running any command below:

```
set -a; source .env; set +a
```

| Variable | Meaning |
|---|---|
| `GCP_PROJECT` | GCP project that hosts everything |
| `GCP_REGION` | Cloud Run region |
| `SERVICE_NAME` | Cloud Run service name |
| `SERVICE_URL` | Public URL of the app |
| `DB_BUCKET` | GCS bucket holding the SQLite file |
| `SERVICE_ACCOUNT` | Cloud Run runtime service account |
| `GCLOUD_ACCOUNT` | gcloud account to use (it is not the default project's account) |
| `DEPLOY_SERVICE_ACCOUNT` | Service account the Cloud Build trigger runs as |

If `.env` is missing, ask the user for these values; do not guess them.

## Stack and layout

- `app.py`: the whole Flask app (routes, SQLite, GCS sync, Secret Manager, Gmail OAuth and sending).
- `templates/`: Jinja templates. `base.html` is the layout; `index.html` lists draws; `group.html` is one draw (participants, draw, resend, reveal); `settings.html` is the Gmail setup; `login.html` covers both first-time password setup and normal login; `email.txt` and `email.html` are the email sent to each giver.
- `static/style.css`: plain CSS with light and dark themes through CSS variables.
- `Dockerfile`: python:3.12-slim running gunicorn with **1 worker and 8 threads**.
- Local venv: `.venv/` (`.venv/bin/pip install -r requirements.txt`).

## How state works (read before changing anything)

- **SQLite in GCS.** The DB is the object `amigosecreto.db` in `$DB_BUCKET`. At startup it is downloaded to `/tmp/amigosecreto.db`. Every write goes through `write(fn)`, which takes a lock, commits, takes a snapshot with the sqlite backup API, and uploads it. This only works with **one writer**, so Cloud Run runs with `--max-instances 1` and gunicorn with 1 worker. Do not raise either one.
- **Tables:** `groups` (name, budget, event_date, drawn_at) and `participants` (group_id, name, email, assigned_to, email_sent; email is unique per group).
- **Editing after the draw:** `/g/<id>/participants/<pid>/edit` changes name/email and keeps the matches. A new email resets `email_sent` to 0; the form can send the email right away.
- **Draw algorithm:** shuffle with `SystemRandom` and form one single cycle where each person gives to the next. Nobody draws themself and there are no closed pairs. A group needs at least 3 people. Removing a participant resets the draw.

## Secrets (Secret Manager, in `$GCP_PROJECT`)

| Secret | Content | Written by |
|---|---|---|
| `amigosecreto-admin-password` | werkzeug password hash | The first visitor on `/login` (only if the secret has no versions) |
| `amigosecreto-gmail-client` | JSON `{client_id, client_secret}` of the OAuth **Web application** client | The `/settings` form |
| `amigosecreto-gmail-token` | JSON `{refresh_token, email}` | The `/oauth2callback` route after "Conectar con Google" |
| `amigosecreto-secret-key` | Flask session signing key | Created by hand; mounted as env `SECRET_KEY` |
| `amigosecreto-app-password` | Old static password, **unused** | Safe to delete |

- The app reads secrets through `read_secret` and `write_secret`, using the project in the container's env `SECRETS_PROJECT`. If `SECRETS_PROJECT` is empty, secrets live in memory (local dev and tests).
- Values are **cached in memory**. After changing a secret by hand, redeploy or restart the service.
- **Reset the admin password:** disable or destroy the versions of `amigosecreto-admin-password`, then redeploy. The next visitor creates a new one.
- The OAuth consent screen is External and **In production**; in Testing mode the refresh token would expire after 7 days. The redirect URI registered on the client is `$SERVICE_URL/oauth2callback`. If the service URL changes, update that URI in the console.
- Scopes: `openid email https://www.googleapis.com/auth/gmail.send`. The sender address comes from the id_token's email.
- The Web OAuth client cannot be created with gcloud or the SDK, only in the console.

## GCP resources

- Cloud Run service `$SERVICE_NAME` in `$GCP_REGION`, public (`--allow-unauthenticated`); the app has its own login.
- Service account `$SERVICE_ACCOUNT`:
  - `storage.objectAdmin` on the bucket;
  - `secretAccessor` and `secretVersionAdder` on the admin and Gmail secrets;
  - `secretAccessor` on the secret key.
- Cloud Build (2nd gen) in `$GCP_REGION`: connection `amigosecreto-github` (Cloud Build GitHub App), linked repository `amigosecreto`, trigger `amigosecreto-deploy` on pushes to `^main$` running `cloudbuild.yaml`.
- Deployer service account `$DEPLOY_SERVICE_ACCOUNT` (the trigger runs as it): `artifactregistry.writer` on the `amigosecreto` Artifact Registry repo, `run.developer` on the service only, `iam.serviceAccountUser` on `$SERVICE_ACCOUNT`, `logging.logWriter` on the project.
- Docker images: `$GCP_REGION-docker.pkg.dev/$GCP_PROJECT/amigosecreto/app:<git sha>`.
- Container env vars: `DB_BUCKET`, `SECRETS_PROJECT` (= `$GCP_PROJECT`), and `SECRET_KEY` (from the secret).
- `/healthz` is reserved by Cloud Run's frontend, so the health check route is `/health`.

## Commands

**Normal deploy: push to `main`.** The Cloud Build trigger runs `cloudbuild.yaml`: a sanity check, image build, push to Artifact Registry, deploy to Cloud Run (only the image changes; env, secrets, service account and max-instances stay), and a `/health` check. `cloudbuild.yaml` uses only Cloud Build's built-in `$PROJECT_ID`, `$LOCATION` and `$COMMIT_SHA`, so it holds no project values. No keys or GitHub secrets are involved.

Run the trigger by hand, and watch builds:
```
gcloud builds triggers run amigosecreto-deploy --branch main --region "$GCP_REGION" --project "$GCP_PROJECT"
gcloud builds list --region "$GCP_REGION" --project "$GCP_PROJECT" --limit 5
```

Manual deploy from this machine (fallback; builds with Cloud Build from source):
```
gcloud run deploy "$SERVICE_NAME" --source . --project "$GCP_PROJECT" --region "$GCP_REGION" --account "$GCLOUD_ACCOUNT" --quiet
```

Run locally (in-memory secrets, local DB, no bucket):
```
DB_PATH=/tmp/as.db .venv/bin/python app.py   # http://localhost:8080
```

Logs:
```
gcloud logging read "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"$SERVICE_NAME\"" --project "$GCP_PROJECT" --limit 50 --freshness 1d
```

Tests: there is no test suite yet. Earlier checks were done with Flask's `test_client()` in one-off scripts, with `requests.post` mocked for the OAuth token exchange. Use the same base_url on every request so the session cookie is sent.

## Conventions

- Everything visible to users is in Spanish.
- Keep the app as a single `app.py` file with server-rendered templates and no JS framework.
- Every DB mutation must go through `write()`, or it will not be persisted to GCS.
- Never show the giver→receiver pairing outside the "Ver quién le tocó a quién" reveal (for example in flash messages). Resend messages list only the givers' names.
- Emails are `multipart/alternative` (`templates/email.txt` + `templates/email.html`) with From/Reply-To/Date/Message-ID, a personal subject without emoji, and a footer saying why the person got the email. Keep both templates in sync and keep that shape, which helps keep them out of spam.
- The repo is public: never commit concrete project IDs, URLs, emails or credentials. Put new values in `.env` and reference them by variable name.
