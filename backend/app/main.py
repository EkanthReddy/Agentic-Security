from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
import os
import secrets
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from redis.asyncio import Redis

from . import db
from .connectors import generate_seed
from .detection import detect, DEFAULT_THRESHOLDS
from .models import Decoy, EventBatch, ExecuteRequest, SecurityEvent, Source, StatusUpdate
from .playbooks import engine

app = FastAPI(title="SENTINEL·X SaaS API", version="1.0.0")
allowed_origins = os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins, allow_methods=["*"], allow_headers=["*"])
JWT_SECRET = os.getenv("JWT_SECRET", "local-only-change-this-secret-before-deployment")
APP_ENV = os.getenv("APP_ENV", "development")
redis_client: Redis | None = None


@app.on_event("startup")
async def startup():
    global redis_client
    if APP_ENV == "production" and (len(JWT_SECRET) < 32 or "local-" in JWT_SECRET or "change-this" in JWT_SECRET):
        raise RuntimeError("Set a unique JWT_SECRET of at least 32 characters in production")
    db.bootstrap_managed_database()
    redis_client=Redis.from_url(os.getenv("REDIS_URL","redis://localhost:6379/0"),decode_responses=True)
    await redis_client.ping()


@app.on_event("shutdown")
async def shutdown():
    if redis_client: await redis_client.aclose()


class RegisterRequest(BaseModel):
    organization: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=256)


class LoginRequest(BaseModel):
    email: str
    password: str


class IntegrationRequest(BaseModel):
    provider: str = Field(pattern="^(entra|aws|okta|m365|edr)$")
    label: str = Field(min_length=2, max_length=100)


class WebhookBatch(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=500)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def create_token(user: dict) -> str:
    now = datetime.now(timezone.utc)
    head = b64(json.dumps({"alg":"HS256","typ":"JWT"},separators=(",",":")).encode())
    body = b64(json.dumps({"sub":user["user_id"],"tenant_id":user["tenant_id"],"email":user["email"],"role":user["role"],"iat":int(now.timestamp()),"exp":int((now+timedelta(hours=8)).timestamp())},separators=(",",":")).encode())
    signature = b64(hmac.new(JWT_SECRET.encode(),f"{head}.{body}".encode(),hashlib.sha256).digest())
    return f"{head}.{body}.{signature}"


def decode_token(token: str) -> dict:
    try:
        head,body,sig=token.split(".")
        expected=b64(hmac.new(JWT_SECRET.encode(),f"{head}.{body}".encode(),hashlib.sha256).digest())
        if not hmac.compare_digest(sig,expected): raise ValueError()
        claims=json.loads(base64.urlsafe_b64decode(body+"="*((4-len(body)%4)%4)))
        if claims.get("exp",0) < datetime.now(timezone.utc).timestamp(): raise ValueError()
        if not claims.get("tenant_id") or not claims.get("sub"): raise ValueError()
        return claims
    except Exception:
        raise HTTPException(401,"Invalid or expired access token")


def current_user(authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401,"Bearer token required")
    return decode_token(authorization[7:])


def tenant_scope(authorization: str | None) -> str:
    return current_user(authorization)["tenant_id"]


@app.get("/health")
async def health():
    try:
        with db.connect() as conn: conn.execute("SELECT 1")
        redis_status="connected"
        if redis_client:
            try: await redis_client.ping()
            except Exception: redis_status="unavailable"
        return {"status":"ok","database":"connected","redis":redis_status}
    except Exception as exc:
        raise HTTPException(503,"Database unavailable") from exc


@app.post("/auth/register")
async def register(body: RegisterRequest):
    try:
        user=db.register(body.organization,body.email,body.password)
    except Exception as exc:
        if "unique" in str(exc).lower(): raise HTTPException(409,"An account with that email already exists")
        raise HTTPException(503,"Account registration failed") from exc
    return {"access_token":create_token(user),"token_type":"bearer","user":user}


@app.post("/auth/login")
async def login(body: LoginRequest):
    try: user=db.login(body.email,body.password)
    except Exception as exc: raise HTTPException(503,"Authentication service unavailable") from exc
    if not user: raise HTTPException(401,"Invalid email or password")
    return {"access_token":create_token(user),"token_type":"bearer","user":user}


@app.get("/auth/me")
async def me(authorization: str | None = Header(default=None)):
    claims=current_user(authorization)
    return {k:claims[k] for k in ("sub","tenant_id","email","role")}


@app.post("/ingest/events")
async def ingest(batch: EventBatch, authorization: str | None = Header(default=None)):
    tenant=tenant_scope(authorization)
    if any(e.tenant_id != tenant for e in batch.events): raise HTTPException(403,"Cross-tenant event write denied")
    if not redis_client: raise HTTPException(503,"Telemetry queue unavailable")
    for event in batch.events:
        await redis_client.xadd("sentinel:events",{"tenant_id":tenant,"payload":event.model_dump_json()})
    return {"accepted":len(batch.events),"queued":len(batch.events)}


@app.get("/integrations")
async def integrations(authorization: str | None = Header(default=None)):
    return db.integration_list(tenant_scope(authorization))


@app.post("/integrations")
async def create_integration(body: IntegrationRequest, authorization: str | None = Header(default=None)):
    tenant=tenant_scope(authorization)
    integration_id=str(uuid4())
    ingest_key="sx_live_"+secrets.token_urlsafe(32)
    db.integration_create(tenant,integration_id,body.provider,body.label,hashlib.sha256(ingest_key.encode()).hexdigest())
    return {"id":integration_id,"provider":body.provider,"label":body.label,"status":"awaiting_events",
            "endpoint":f"/integrations/{integration_id}/events","ingest_key":ingest_key}


@app.delete("/integrations/{integration_id}")
async def delete_integration(integration_id: str, authorization: str | None = Header(default=None)):
    if not db.integration_delete(tenant_scope(authorization),integration_id):
        raise HTTPException(404,"Integration not found")
    return {"deleted":True}


@app.post("/integrations/{integration_id}/events")
async def integration_events(integration_id: str, batch: WebhookBatch,
                             x_sentinel_key: str | None = Header(default=None)):
    if not x_sentinel_key or not x_sentinel_key.startswith("sx_live_"):
        raise HTTPException(401,"Valid X-Sentinel-Key required")
    record=db.resolve_integration_key(hashlib.sha256(x_sentinel_key.encode()).hexdigest())
    if not record or record["id"] != integration_id:
        raise HTTPException(401,"Invalid integration key")
    provider=Source(record["provider"])
    if not redis_client:
        raise HTTPException(503,"Telemetry queue unavailable")
    parsed=[]
    for item in batch.events:
        try:
            event=SecurityEvent.model_validate({**item,"tenant_id":record["tenant_id"],"source":provider.value})
        except Exception as exc:
            raise HTTPException(422,"An event could not be normalized to the Sentinel·X event format") from exc
        parsed.append(event)
    for event in parsed:
        await redis_client.xadd("sentinel:events",{"tenant_id":record["tenant_id"],"payload":event.model_dump_json()})
    db.integration_seen(record["tenant_id"],integration_id)
    return {"accepted":len(parsed),"queued":len(parsed)}


@app.get("/events")
async def get_events(user: str | None = None, from_: datetime | None = Query(default=None,alias="from"), to: datetime | None = None,
                     limit: int = Query(default=100,ge=1,le=500), offset: int = Query(default=0,ge=0), authorization: str | None = Header(default=None)):
    return db.list_events(tenant_scope(authorization),user,from_,to,limit,offset)


@app.get("/alerts")
async def get_alerts(severity: str | None = None,status: str | None = None,limit: int = Query(default=100,ge=1,le=500),offset: int = Query(default=0,ge=0),authorization: str | None = Header(default=None)):
    return db.list_alerts(tenant_scope(authorization),severity,status,limit,offset)


@app.get("/alerts/{alert_id}")
async def get_alert(alert_id: str,authorization: str | None = Header(default=None)):
    alert=db.get_alert(tenant_scope(authorization),alert_id)
    if not alert: raise HTTPException(404,"Alert not found")
    return alert.model_dump(mode="json")


@app.post("/alerts/{alert_id}/status")
async def update_alert_status(alert_id: str,body: StatusUpdate,authorization: str | None = Header(default=None)):
    alert=db.set_alert_status(tenant_scope(authorization),alert_id,body.status.value)
    if not alert: raise HTTPException(404,"Alert not found")
    return alert.model_dump(mode="json")


@app.get("/decoys")
async def list_decoys(authorization: str | None = Header(default=None)):
    return [d.model_dump() for d in db.decoy_list(tenant_scope(authorization))]


@app.post("/decoys")
async def add_decoy(decoy: Decoy,authorization: str | None = Header(default=None)):
    tenant=tenant_scope(authorization)
    if decoy.tenant_id != tenant: raise HTTPException(403,"Cross-tenant decoy write denied")
    db.decoy_save(decoy)
    return decoy.model_dump()


@app.put("/decoys/{decoy_id}")
async def update_decoy(decoy_id: str,body: Decoy,authorization: str | None = Header(default=None)):
    tenant=tenant_scope(authorization)
    if body.tenant_id != tenant: raise HTTPException(403,"Cross-tenant decoy write denied")
    body.id=decoy_id
    db.decoy_save(body)
    return body.model_dump()


@app.delete("/decoys/{decoy_id}")
async def delete_decoy(decoy_id: str,authorization: str | None = Header(default=None)):
    if not db.decoy_delete(tenant_scope(authorization),decoy_id): raise HTTPException(404,"Decoy not found")
    return {"deleted":True}


@app.get("/config/detection")
async def get_detection_config(authorization: str | None = Header(default=None)):
    return db.thresholds(tenant_scope(authorization))


@app.put("/config/detection")
async def put_detection_config(values: dict[str,int],authorization: str | None = Header(default=None)):
    if any(k not in DEFAULT_THRESHOLDS or not 1<=v<=100 for k,v in values.items()):
        raise HTTPException(422,"Threshold keys must be R1, R2, R3, R4, or alert; values 1-100")
    return db.set_thresholds(tenant_scope(authorization),values)


@app.post("/playbooks/{playbook_id}/execute")
async def execute(playbook_id: str,body: ExecuteRequest,authorization: str | None = Header(default=None)):
    user=current_user(authorization)
    approver=user["email"] if body.approved_by and body.approved_by==user["email"] else None
    try: run=await engine.execute(user["tenant_id"],playbook_id,approved_by=approver,params={},severity="CRITICAL")
    except KeyError: raise HTTPException(404,"Playbook not found")
    db.save_run(user["tenant_id"],run)
    return run


@app.get("/playbooks/runs")
async def runs(authorization: str | None = Header(default=None)):
    return db.list_runs(tenant_scope(authorization))


@app.get("/account/plan")
async def account_plan(authorization: str | None = Header(default=None)):
    return db.account_plan(tenant_scope(authorization))


@app.get("/metrics/overview")
async def overview(authorization: str | None = Header(default=None)):
    return db.overview(tenant_scope(authorization))


@app.get("/exposure/findings")
async def findings(authorization: str | None = Header(default=None)):
    tenant_scope(authorization)
    return [{"id":"exp-1","severity":"HIGH","title":"Legacy service principal has broad vault read access","asset":"kv/deploy"},
            {"id":"exp-2","severity":"MEDIUM","title":"Egress policy permits unrestricted HTTPS","asset":"workload/build-runner"}]


@app.post("/demo/seed")
async def seed(authorization: str | None = Header(default=None)):
    tenant=tenant_scope(authorization)
    db.reset_demo(tenant)
    items=generate_seed(tenant)
    db.add_events(tenant,items)
    decoys=[Decoy(tenant_id=tenant,type=t,resource=r,placement_notes=n) for t,r,n in [
        ("canary_key","kv/canary-signing-key","Key Vault canary key"),
        ("decoy_repo","repo/decoy-infra","GitHub lure repository"),
        ("fake_app","app/decoy-supplier-portal","Supplier portal decoy")]]
    for decoy in decoys: db.decoy_save(decoy)
    found=detect(items,{d.resource for d in decoys},db.thresholds(tenant))
    db.add_alerts(tenant,found)
    if found:
        for pb in ("PB-01","PB-02","PB-03"):
            run=await engine.execute(tenant,pb,{"alert_id":found[0].id},severity=found[0].severity)
            db.save_run(tenant,run)
        run=await engine.execute(tenant,"PB-04",{"alert_id":found[0].id})
        db.save_run(tenant,run)
    return {"events":len(items),"alerts":[a.model_dump(mode="json") for a in found],"decoys":len(decoys)}
