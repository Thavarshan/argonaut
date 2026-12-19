# Cloud Run deployment guide

This guide gives manual steps for a Cloud Run deployment. Do not run
these steps from CI or from an automated agent. Run them yourself after
you review each value.

Set these shell variables first. Use a Tier 1 region, for example
`us-central1` or `europe-west1`. Confirm the current Cloud Run free
tier limits on the Google Cloud Run pricing page before you start.

```sh
export PROJECT_ID='your-project-id'
export REGION='us-central1'
export SERVICE='argonaut'
export REPOSITORY='argonaut'
export SECRET_NAME='argonaut-hmac-secret'
export IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}"
export IMAGE="${IMAGE}/${REPOSITORY}/${SERVICE}:v1"
```

## 1. Enable APIs and create the repository

```sh
gcloud config set project "${PROJECT_ID}"
gcloud services enable \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  billingbudgets.googleapis.com
gcloud artifacts repositories create "${REPOSITORY}" \
  --repository-format=docker \
  --location="${REGION}" \
  --description="Argonaut container images"
gcloud auth configure-docker "${REGION}-docker.pkg.dev"
```

## 2. Build and push the image

Build locally with Docker, or use Cloud Build. The Dockerfile uses a
multi-stage build. The runtime image is distroless and runs as a
non-root user.

```sh
docker build --platform=linux/amd64 -t "${IMAGE}" .
docker push "${IMAGE}"
```

If Docker is not available, use Cloud Build:

```sh
gcloud builds submit --tag "${IMAGE}" .
```

The Cloud Run runtime must be `linux/amd64`.

## 3. Put the HMAC secret in Secret Manager

Generate at least 32 random bytes. Never use a password that a person
typed. Use the same value in the auth service secret store.

```sh
openssl rand -hex 32 > /tmp/argonaut-secret.txt
gcloud secrets create "${SECRET_NAME}" \
  --replication-policy="automatic" \
  --data-file=/tmp/argonaut-secret.txt
rm -f /tmp/argonaut-secret.txt
```

Grant the Cloud Run runtime service account access. If you use the
default compute service account, find its email first. A dedicated
service account is better:

```sh
export RUNTIME_SA="argonaut-run@${PROJECT_ID}.iam.gserviceaccount.com"
gcloud iam service-accounts create argonaut-run \
  --display-name="Argonaut Cloud Run runtime"
gcloud secrets add-iam-policy-binding "${SECRET_NAME}" \
  --member="serviceAccount:${RUNTIME_SA}" \
  --role="roles/secretmanager.secretAccessor"
```

Read the secret with your auth service from its own secret store. Do
not print the value in a shell history or a log.

## 4. Deploy the Cloud Run service

Use a Tier 1 region. Cloud Run has a free tier per month. Confirm the
current limits on the Cloud Run pricing page before the first deploy.
The region affects latency to the Worker and the free tier.

```sh
gcloud run deploy "${SERVICE}" \
  --image="${IMAGE}" \
  --region="${REGION}" \
  --platform=managed \
  --service-account="${RUNTIME_SA}" \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=2 \
  --concurrency=4 \
  --cpu=1 \
  --memory=256Mi \
  --timeout=15s \
  --set-secrets="ARGONAUT_HMAC_SECRET=${SECRET_NAME}:latest" \
  --set-env-vars="ARGONAUT_LOG=info"
```

Notes on the flags:

- `--allow-unauthenticated` removes the Cloud Run IAM check. The app
  does its own HMAC check for every route except `/healthz`. This lets
  the Worker call the service with the shared HMAC secret only.
- `--min-instances=0` lets the service scale to zero when it is idle.
  The first request after idle has a cold start.
- `--max-instances=2` caps cost and total concurrency at eight hashes.
- `--concurrency=4` matches the default hash semaphore of four.
- `--cpu=1` gives one CPU per instance, shared by the four requests.
- `--timeout=15s` is above the app request timeout of 10 s. The app can
  return a JSON error before Cloud Run stops the request.
- `--memory=256Mi` is the minimum safe choice. See the memory section.
- Do not set `--no-cpu-throttling`. Cloud Run uses request-based billing
  by default, and the CPU is allocated only during requests. Argonaut
  does no work between requests.
- The app listens on `0.0.0.0` and the `PORT` variable. Do not set
  `PORT` unless you also change the container port.

For the optional rotation secret, add a second entry to the same flag:

```text
--set-secrets="ARGONAUT_HMAC_SECRET=${SECRET_NAME}:latest,\
ARGONAUT_HMAC_SECRET_PREVIOUS=${SECRET_NAME}:${OLD_VERSION}"
```

## 5. Why memory is 256 MiB

Argon2id with m=19456 KiB uses about 19 MiB for each active hash. The
semaphore allows four hashes at once, so the hash memory is about
4 * 19 MiB = 76 MiB. Add the Rust runtime, the allocator, request
buffers, the binary and the container overhead. The total is well above
128 MiB with a margin. A 256 MiB limit gives that margin and avoids an
out-of-memory stop during a burst. If you raise concurrency above four,
or raise `ARGONAUT_MEMORY_KIB`, raise the memory limit first.

## 6. Create a billing budget alert

Set a budget alert below the level that would worry you. The alert does
not stop traffic. It sends a message so that you can act.

```sh
export BILLING_ACCOUNT_ID='your-billing-account-id'
gcloud billing budgets create \
  --billing-account="${BILLING_ACCOUNT_ID}" \
  --display-name="argonaut-monthly-budget" \
  --budget-amount=20USD \
  --threshold-rule=percent=50 \
  --threshold-rule=percent=90 \
  --threshold-rule=percent=100
```

Change the amount and the currency to match your billing account. The
Console path is Billing, then Budgets and alerts, then Create budget.

## 7. Secret rotation

Argonaut accepts the current secret and one previous secret. This
allows a rotation without a gap in service.

1. Create a new version of the secret with at least 32 random bytes.
2. Deploy with the new version as `ARGONAUT_HMAC_SECRET` and the old
   version as `ARGONAUT_HMAC_SECRET_PREVIOUS`.
3. Update the auth service to sign with the new secret. Wait for the
   rollout of both sides.
4. Remove `ARGONAUT_HMAC_SECRET_PREVIOUS` and deploy again.
5. Disable the old secret version in Secret Manager.

Commands for the middle steps:

```sh
export SECRET_BINDING="ARGONAUT_HMAC_SECRET=${SECRET_NAME}:${NEW_VERSION}"
export SECRET_BINDING="${SECRET_BINDING},ARGONAUT_HMAC_SECRET_PREVIOUS="
export SECRET_BINDING="${SECRET_BINDING}${SECRET_NAME}:${OLD_VERSION}"

gcloud secrets versions add "${SECRET_NAME}" \
  --data-file=/tmp/argonaut-secret-new.txt
gcloud run services update "${SERVICE}" \
  --region="${REGION}" \
  --set-secrets="${SECRET_BINDING}"
```

Use a timestamp or a secret version number for `${NEW_VERSION}` and
`${OLD_VERSION}`. Remove the temporary secret file after the deploy.

Never print the old or the new secret in a log. The service redacts
secrets in `Debug` output, but the Operator must also protect the files.

## 8. Read the logs for hash duration

Argonaut writes one JSON log line for each request to stdout. Cloud
Logging reads the `severity` field. Each line has `request_id`, `route`,
`status`, `duration_ms` and `hash_duration_ms`.

```sh
export LOG_FORMAT='table(timestamp,jsonPayload.route,jsonPayload.status,'
export LOG_FORMAT="${LOG_FORMAT}jsonPayload.duration_ms,"
export LOG_FORMAT="${LOG_FORMAT}jsonPayload.hash_duration_ms,"
export LOG_FORMAT="${LOG_FORMAT}jsonPayload.request_id)"

gcloud logging read \
  'resource.type="cloud_run_revision"
   AND resource.labels.service_name="argonaut"
   AND jsonPayload.message="request completed"' \
  --project="${PROJECT_ID}" \
  --limit=50 \
  --format="${LOG_FORMAT}"
```

`hash_duration_ms` is the Argon2 work only. `duration_ms` is the whole
request. A large gap between the two values points to a queue wait, a
slow body read or a cold start. The first request after idle also
starts the service and builds the dummy hash.

In Logs Explorer, use this filter:

```text
resource.type="cloud_run_revision"
resource.labels.service_name="argonaut"
jsonPayload.message="request completed"
```

To find slow hash requests, sort on `jsonPayload.hash_duration_ms`
descending. To find overload errors, filter on
`jsonPayload.status=503`.
