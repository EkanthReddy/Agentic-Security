# SENTINEL·X SaaS

Multi-tenant security monitoring SaaS starter with organization signup, tenant JWTs, PostgreSQL row-level security, Redis Streams ingestion, a deterministic detection worker, decoys, approval-gated response actions, and a React SOC console.

## Start locally

1. Copy `.env.example` to `.env`. Change the secrets before exposing this stack outside a local machine.
2. Run `docker compose up --build` from this folder.
3. Open http://localhost:5173 and create an organization account. Passwords need at least 12 characters.
4. Select **Run demo seed** to load the 333-event scenario into your workspace.

The API documentation is at http://localhost:8000/docs. `/health` reports PostgreSQL and Redis status. PostgreSQL initializes a restricted `sentinel_app` role and forced row-level security policies; all tenant data transactions set the tenant scope inside the database transaction. The API role is not a superuser and cannot bypass RLS.

For a GitHub-to-Railway deployment without Docker on your computer, follow [RAILWAY.md](RAILWAY.md).

## Services and data flow

```text
Browser -> React/Vite -> FastAPI -> PostgreSQL (RLS scoped by tenant_id)
                                -> Redis Streams -> async detection worker
                                                     -> alerts / decoys / audit
```

Organizations and users are stored in PostgreSQL. User passwords are Argon2 hashes; the app role can insert user rows but can only resolve a login through a narrow email lookup function. Login returns an 8-hour HS256 JWT; the tenant ID and role come from the signed claims, never a caller-supplied tenant header. Event batches are validated against the signed tenant then queued on Redis Streams. The worker persists them, evaluates rolling 24-hour user sessions, stores alerts, and records automatic playbook runs. PostgreSQL has persistent Docker volume storage.

## Plug-and-play source onboarding

The Integrations screen is the source setup center. A workspace owner can create a separate receiver for Microsoft Entra ID, AWS CloudTrail, Okta, Microsoft 365, or an endpoint/SIEM relay. Sentinel·X returns a source-specific HTTPS endpoint and a one-time `X-Sentinel-Key`; only its SHA-256 hash is stored. The key resolves to a tenant and provider on the server, so the event sender does not need a user JWT and cannot choose another tenant. Deleting a connection revokes its key.

Send batches as `{"events":[...]}` to the returned endpoint. Each event needs `event_id`, `ts` (UTC ISO-8601), `user`, `src_ip`, `action`, `resource`, and `result` (`success`, `failure`, or `denied`); `stage` is optional. Sentinel·X assigns the tenant and provider from the connection, validates the event, deduplicates by `(tenant_id,event_id)`, and queues it. The UI changes the connection from **Awaiting first events** to **Receiving events** after a batch arrives.

This is a quick setup path through a common event receiver. It does not yet perform provider OAuth consent or install cloud-side forwarding rules automatically: the customer configures a provider webhook, EventBridge rule, SIEM, or small relay to forward normalized records. Native provider authorization wizards and field-mapping templates are the next connector layer. Never put the one-time key in source code; place it in the forwarding service's secret store and rotate it by deleting and recreating the connection.

## Detection and response

The engine uses deterministic rules: compressed attack stages (+30), machine-like event timing (+25), broad resource enumeration (+20), and repeated fail-then-success retries (+25). A registered decoy touch overrides the score to 100 / CRITICAL. Alerts begin at 60. Each hit adds readable evidence. Threshold overrides are tenant scoped in `/config/detection`. IP addresses are context only, not primary detection signals.

PB-01 runs automatically for critical alerts; PB-02 and PB-03 are automatic. PB-04 host isolation always stays pending until an authorized person explicitly approves it. Action attempts are appended to the audit table; the app DB role only has INSERT and SELECT on that table. The current providers are mocks and perform no real containment.

## SaaS deployment checklist

- Provision PostgreSQL 16 and Redis 7, then run the SQL initialization scripts once with a database owner account. Give the API only the restricted `sentinel_app` credentials.
- Build and deploy the API and production Nginx frontend separately; set `DATABASE_URL`, `REDIS_URL`, `JWT_SECRET`, `CORS_ORIGINS`, and the frontend build argument `VITE_API_BASE_URL` through the hosting platform's secret/config manager.
- Use managed TLS, backups, monitoring, log redaction, retention controls, and a secret rotation procedure. Set an explicit allowed frontend origin.
- Set `APP_ENV=production`; the API refuses the known development JWT secret in production.
- Add an email verification and password reset provider before public signup. Add a billing provider and subscription lifecycle before charging customers. Tenant plans have a trial-ready schema, but billing is not connected in this starter.
- Real Entra, AWS, Okta, and SOAR connectors require tenant consent, webhook verification, and production credentials. Current action providers are mocks.

## API

- `POST /auth/register`, `POST /auth/login`, `GET /auth/me`
- `POST /ingest/events`, `GET /events`
- `GET /alerts`, `GET /alerts/{id}`, `POST /alerts/{id}/status`
- `GET|POST|PUT|DELETE /decoys`
- `GET|PUT /config/detection`
- `POST /playbooks/{id}/execute`, `GET /playbooks/runs`
- `GET /metrics/overview`, `GET /exposure/findings`, `POST /demo/seed`
- `GET /account/plan` (trial-ready tenant metadata; no billing processor wired yet)
- `GET|POST /integrations`, `DELETE /integrations/{id}`, `POST /integrations/{id}/events` (plug-and-play normalized event receiver)

OpenAPI: `/openapi.json`. Pytest suite: `cd backend && pytest`.

## Presentation and user guide

- [SENTINEL·X pitch deck](docs/SENTINELX_Pitch_Deck.pptx)
- [SENTINEL·X platform usage guide](docs/SENTINELX_Platform_Usage_Guide.docx)
