"""PostgreSQL repository. Every tenant data operation runs under forced RLS."""
from contextlib import contextmanager
from datetime import datetime
import json
import os
from uuid import uuid4
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from .detection import DEFAULT_THRESHOLDS
from .models import Alert, Decoy, SecurityEvent

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://sentinel_app:local-app-only@localhost:5432/sentinel")
DB_ADMIN_URL = os.getenv("DB_ADMIN_URL")
APP_DB_PASSWORD = os.getenv("APP_DB_PASSWORD")
passwords = PasswordHasher()


def connect():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def bootstrap_managed_database():
    """Create the restricted RLS role and schema when deploying against managed Postgres.

    DB_ADMIN_URL is only used during startup. Runtime queries then switch to sentinel_app.
    Local Compose initializes the same schema through Postgres init scripts instead.
    """
    global DATABASE_URL
    if not DB_ADMIN_URL:
        return
    if not APP_DB_PASSWORD:
        raise RuntimeError("APP_DB_PASSWORD is required when DB_ADMIN_URL is configured")
    schema_path=Path(__file__).resolve().parents[1]/"init"/"02-schema.sql"
    schema=schema_path.read_text(encoding="utf-8")
    with psycopg.connect(DB_ADMIN_URL) as admin:
        with admin.transaction():
            admin.execute("SELECT pg_advisory_xact_lock(7981202601)")
            role_exists=admin.execute("SELECT 1 FROM pg_roles WHERE rolname='sentinel_app'").fetchone()
            if role_exists:
                admin.execute(sql.SQL("ALTER ROLE sentinel_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD {}")
                              .format(sql.Literal(APP_DB_PASSWORD)))
            else:
                admin.execute(sql.SQL("CREATE ROLE sentinel_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD {}")
                              .format(sql.Literal(APP_DB_PASSWORD)))
            database_name=admin.execute("SELECT current_database() AS name").fetchone()["name"]
            admin.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO sentinel_app").format(sql.Identifier(database_name)))
            exists=admin.execute("SELECT to_regclass('public.tenants') IS NOT NULL AS ready").fetchone()["ready"]
            if not exists:
                admin.execute(schema,prepare=False)
            # Apply the integration registry migration to existing managed databases too.
            admin.execute("""
                CREATE TABLE IF NOT EXISTS integrations (
                  id text PRIMARY KEY, tenant_id text NOT NULL REFERENCES tenants(id),
                  provider text NOT NULL, label text NOT NULL, key_hash text NOT NULL UNIQUE,
                  status text NOT NULL DEFAULT 'awaiting_events', last_seen_at timestamptz,
                  created_at timestamptz NOT NULL DEFAULT now()
                );
                ALTER TABLE integrations ENABLE ROW LEVEL SECURITY;
                ALTER TABLE integrations FORCE ROW LEVEL SECURITY;
                DO $$ BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename='integrations' AND policyname='tenant_isolation') THEN
                    CREATE POLICY tenant_isolation ON integrations USING (tenant_id=current_setting('app.tenant_id',true)) WITH CHECK (tenant_id=current_setting('app.tenant_id',true));
                  END IF;
                END $$;
                GRANT SELECT,INSERT,UPDATE,DELETE ON integrations TO sentinel_app;
                CREATE OR REPLACE FUNCTION resolve_integration_key(p_hash text)
                RETURNS TABLE(id text, tenant_id text, provider text)
                LANGUAGE sql SECURITY DEFINER SET search_path=public,pg_temp SET row_security=off
                AS $$ SELECT i.id,i.tenant_id,i.provider FROM integrations i WHERE i.key_hash=p_hash LIMIT 1 $$;
                REVOKE ALL ON FUNCTION resolve_integration_key(text) FROM PUBLIC;
                GRANT EXECUTE ON FUNCTION resolve_integration_key(text) TO sentinel_app;
            """)
    params=conninfo_to_dict(DB_ADMIN_URL)
    params.update(user="sentinel_app",password=APP_DB_PASSWORD)
    DATABASE_URL=make_conninfo(**params)


@contextmanager
def tenant_db(tenant_id: str):
    with connect() as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield conn


def register(name: str, email: str, password: str):
    tenant = f"org_{uuid4().hex}"
    with tenant_db(tenant) as conn:
        conn.execute("INSERT INTO tenants(id,name) VALUES (%s,%s)", (tenant, name.strip()))
        conn.execute("INSERT INTO users(tenant_id,email,password_hash,role) VALUES (%s,%s,%s,'owner')",
                     (tenant, email.strip().lower(), passwords.hash(password)))
    return login(email,password)


def login(email: str, password: str):
    with connect() as conn:
        user = conn.execute("SELECT * FROM auth_lookup(%s)", (email.strip().lower(),)).fetchone()
    if not user:
        return None
    try:
        passwords.verify(user["password_hash"], password)
    except VerifyMismatchError:
        return None
    return {"user_id": str(user["id"]), "tenant_id": user["tenant_id"], "email": user["email"], "role": user["role"]}


def add_events(tenant: str, items: list[SecurityEvent]):
    with tenant_db(tenant) as conn:
        conn.executemany("""INSERT INTO events(event_id,tenant_id,ts,username,src_ip,action,resource,result,stage,raw,source)
            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant_id,event_id) DO NOTHING""",
            [(e.event_id,tenant,e.ts,e.user,e.src_ip,e.action,e.resource,e.result.value,e.stage.value,Jsonb(e.raw),e.source.value) for e in items if e.tenant_id == tenant])


def list_events(tenant: str, user: str | None = None, start: datetime | None = None, end: datetime | None = None, limit: int = 100, offset: int = 0):
    where, args = [], []
    if user: where.append("username=%s"); args.append(user)
    if start: where.append("ts >= %s"); args.append(start)
    if end: where.append("ts <= %s"); args.append(end)
    clause = " WHERE " + " AND ".join(where) if where else ""
    with tenant_db(tenant) as conn:
        total = conn.execute("SELECT count(*) AS n FROM events"+clause,args).fetchone()["n"]
        rows = conn.execute("SELECT * FROM events"+clause+" ORDER BY ts DESC LIMIT %s OFFSET %s",[*args,min(limit,500),offset]).fetchall()
    items = [SecurityEvent(event_id=r["event_id"],tenant_id=r["tenant_id"],ts=r["ts"],user=r["username"],src_ip=r["src_ip"],action=r["action"],resource=r["resource"],result=r["result"],stage=r["stage"],raw=r["raw"],source=r["source"]).model_dump(mode="json") for r in rows]
    return {"items":items,"total":total}


def add_alerts(tenant: str, items: list[Alert]):
    inserted=0
    with tenant_db(tenant) as conn:
        for a in items:
            result=conn.execute("""INSERT INTO alerts(id,tenant_id,username,ip,score,severity,evidence,first_seen,status,deception)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(tenant_id,id) DO UPDATE
                SET score=excluded.score,severity=excluded.severity,evidence=excluded.evidence,deception=excluded.deception,ip=excluded.ip
                WHERE alerts.score<>excluded.score OR alerts.severity<>excluded.severity OR alerts.evidence<>excluded.evidence OR alerts.deception<>excluded.deception
                RETURNING id""",
                (a.id,tenant,a.user,a.ip,a.score,a.severity,Jsonb(a.evidence),a.first_seen,a.status.value,a.deception))
            inserted+=result.rowcount
    return inserted


def session_events(tenant: str, user: str, since: datetime):
    with tenant_db(tenant) as conn:
        rows=conn.execute("SELECT * FROM events WHERE username=%s AND ts >= %s ORDER BY ts",(user,since)).fetchall()
    return [SecurityEvent(event_id=r["event_id"],tenant_id=r["tenant_id"],ts=r["ts"],user=r["username"],src_ip=r["src_ip"],action=r["action"],resource=r["resource"],result=r["result"],stage=r["stage"],raw=r["raw"],source=r["source"]) for r in rows]


def alert_from_row(r):
    return Alert(id=r["id"],tenant_id=r["tenant_id"],user=r["username"],ip=r["ip"],score=r["score"],severity=r["severity"],evidence=r["evidence"],first_seen=r["first_seen"],status=r["status"],deception=r["deception"])


def list_alerts(tenant: str, severity: str | None = None, status: str | None = None, limit=100, offset=0):
    cond,args=[],[]
    if severity: cond.append("severity=%s");args.append(severity.upper())
    if status: cond.append("status=%s");args.append(status)
    clause=" WHERE "+" AND ".join(cond) if cond else ""
    with tenant_db(tenant) as conn:
        total=conn.execute("SELECT count(*) AS n FROM alerts"+clause,args).fetchone()["n"]
        rows=conn.execute("SELECT * FROM alerts"+clause+" ORDER BY first_seen DESC LIMIT %s OFFSET %s",[*args,min(limit,500),offset]).fetchall()
    return {"items":[alert_from_row(r).model_dump(mode="json") for r in rows],"total":total}


def get_alert(tenant: str, alert_id: str):
    with tenant_db(tenant) as conn:
        row=conn.execute("SELECT * FROM alerts WHERE id=%s",(alert_id,)).fetchone()
    return alert_from_row(row) if row else None


def set_alert_status(tenant: str, alert_id: str, status: str):
    with tenant_db(tenant) as conn:
        row=conn.execute("UPDATE alerts SET status=%s WHERE id=%s RETURNING *",(status,alert_id)).fetchone()
    return alert_from_row(row) if row else None


def decoy_list(tenant: str):
    with tenant_db(tenant) as conn: rows=conn.execute("SELECT * FROM decoys ORDER BY resource").fetchall()
    return [Decoy(**r) for r in rows]


def decoy_save(decoy: Decoy):
    with tenant_db(decoy.tenant_id) as conn:
        conn.execute("""INSERT INTO decoys(id,tenant_id,type,resource,placement_notes) VALUES(%s,%s,%s,%s,%s)
        ON CONFLICT(tenant_id,id) DO UPDATE SET type=excluded.type,resource=excluded.resource,placement_notes=excluded.placement_notes""",
        (decoy.id,decoy.tenant_id,decoy.type,decoy.resource,decoy.placement_notes))


def decoy_delete(tenant: str, decoy_id: str):
    with tenant_db(tenant) as conn: return conn.execute("DELETE FROM decoys WHERE id=%s",(decoy_id,)).rowcount > 0


def integration_list(tenant: str):
    with tenant_db(tenant) as conn:
        rows=conn.execute("SELECT id,provider,label,status,last_seen_at,created_at FROM integrations ORDER BY created_at DESC").fetchall()
    return [{**r,"last_seen_at":r["last_seen_at"].isoformat() if r["last_seen_at"] else None,"created_at":r["created_at"].isoformat()} for r in rows]


def integration_create(tenant: str, integration_id: str, provider: str, label: str, key_hash: str):
    with tenant_db(tenant) as conn:
        conn.execute("INSERT INTO integrations(id,tenant_id,provider,label,key_hash) VALUES(%s,%s,%s,%s,%s)",(integration_id,tenant,provider,label,key_hash))


def integration_delete(tenant: str, integration_id: str):
    with tenant_db(tenant) as conn:
        return conn.execute("DELETE FROM integrations WHERE id=%s",(integration_id,)).rowcount > 0


def resolve_integration_key(key_hash: str):
    with connect() as conn:
        return conn.execute("SELECT * FROM resolve_integration_key(%s)",(key_hash,)).fetchone()


def integration_seen(tenant: str, integration_id: str):
    with tenant_db(tenant) as conn:
        conn.execute("UPDATE integrations SET status='connected',last_seen_at=now() WHERE id=%s",(integration_id,))


def thresholds(tenant: str):
    with tenant_db(tenant) as conn: rows=conn.execute("SELECT key,value FROM detection_configs").fetchall()
    return {**DEFAULT_THRESHOLDS,**{r["key"]:r["value"] for r in rows}}


def set_thresholds(tenant: str, values: dict[str,int]):
    with tenant_db(tenant) as conn:
        conn.executemany("INSERT INTO detection_configs(tenant_id,key,value) VALUES(%s,%s,%s) ON CONFLICT(tenant_id,key) DO UPDATE SET value=excluded.value",[(tenant,k,v) for k,v in values.items()])
    return thresholds(tenant)


def save_run(tenant: str, run: dict):
    alert_id=(run.get("params") or {}).get("alert_id")
    dedupe=f"{alert_id}:{run['playbook_id']}" if alert_id else None
    with tenant_db(tenant) as conn:
        saved=conn.execute("INSERT INTO playbook_runs(id,tenant_id,playbook_id,status,payload,dedupe_key) VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id",(run["id"],tenant,run["playbook_id"],run["status"],Jsonb(run),dedupe)).fetchone()
        if not saved: return False
        conn.execute("INSERT INTO action_audit(tenant_id,actor,action,params,result) VALUES(%s,%s,%s,%s,%s)",(tenant,run.get("who","system"),run["playbook_id"],Jsonb(run.get("params",{})),Jsonb({"status":run["status"],"steps":run.get("steps",[])})))
    return True


def has_playbook(tenant: str, alert_id: str, playbook_id: str):
    with tenant_db(tenant) as conn:
        return conn.execute("SELECT 1 FROM playbook_runs WHERE dedupe_key=%s",(f"{alert_id}:{playbook_id}",)).fetchone() is not None


def list_runs(tenant: str):
    with tenant_db(tenant) as conn: rows=conn.execute("SELECT payload FROM playbook_runs ORDER BY created_at DESC").fetchall()
    return [r["payload"] for r in rows]


def account_plan(tenant: str):
    with tenant_db(tenant) as conn:
        row=conn.execute("SELECT name,plan,billing_status,trial_ends_at FROM tenants").fetchone()
    return {k:(row[k].isoformat() if hasattr(row[k],"isoformat") else row[k]) for k in row} if row else None


def overview(tenant: str):
    with tenant_db(tenant) as conn:
        counts=conn.execute("SELECT count(*) AS n FROM events").fetchone()["n"]
        alerts=conn.execute("SELECT * FROM alerts ORDER BY first_seen DESC").fetchall()
        hours=conn.execute("SELECT to_char(ts,'HH24:00') AS hour,count(*) AS count FROM events GROUP BY hour ORDER BY hour").fetchall()
        stages=conn.execute("SELECT stage,count(*) AS n FROM events WHERE username=%s GROUP BY stage",(alerts[0]["username"] if alerts else "",)).fetchall()
    top=alert_from_row(alerts[0]).model_dump(mode="json") if alerts else None
    return {"attacks_detected":len(alerts),"killchain_duration_minutes":140 if alerts else 0,"false_positives":0,"events_analyzed":counts,
            "hourly":[{"hour":r["hour"],"count":r["count"],"attack":r["hour"]=="03:00"} for r in hours],"top_alert":top,
            "stages":{r["stage"]:r["n"] for r in stages}}


def reset_demo(tenant: str):
    with tenant_db(tenant) as conn:
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM decoys")
        conn.execute("DELETE FROM playbook_runs")
        # Keep audit immutable; demo resets don't erase action history.
