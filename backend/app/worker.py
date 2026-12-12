"""Redis Streams consumer with tenant scoped PostgreSQL writes."""
import asyncio
import os
from datetime import timedelta

from redis.asyncio import Redis
from redis.exceptions import ResponseError

from . import db
from .detection import detect
from .models import SecurityEvent
from .playbooks import engine

STREAM="sentinel:events"
GROUP="sentinel-detection"
CONSUMER=os.getenv("WORKER_ID","worker-1")


async def process(tenant: str, event: SecurityEvent):
    db.add_events(tenant,[event])
    window=db.session_events(tenant,event.user,event.ts-timedelta(hours=24))
    decoys=db.decoy_list(tenant)
    alerts=detect(window,{d.resource for d in decoys},db.thresholds(tenant))
    changed=db.add_alerts(tenant,alerts)
    if changed:
        for alert in alerts:
            if alert.severity!="CRITICAL" or db.has_playbook(tenant,alert.id,"PB-01"):
                continue
            playbooks=("PB-01","PB-02","PB-03") if alert.deception else ("PB-01","PB-02")
            for playbook in playbooks:
                result=await engine.execute(tenant,playbook,{"alert_id":alert.id},severity=alert.severity)
                db.save_run(tenant,result)


async def run():
    db.bootstrap_managed_database()
    redis=Redis.from_url(os.getenv("REDIS_URL","redis://localhost:6379/0"),decode_responses=True)
    while True:
        try:
            try: await redis.xgroup_create(STREAM,GROUP,id="0",mkstream=True)
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc): raise
            _,pending,_=await redis.xautoclaim(STREAM,GROUP,CONSUMER,min_idle_time=30000,start_id="0-0",count=50)
            batches=await redis.xreadgroup(GROUP,CONSUMER,{STREAM: '>'},count=100,block=5000)
            messages=pending+[item for _,new_messages in batches for item in new_messages]
            for message_id,fields in messages:
                try:
                    event=SecurityEvent.model_validate_json(fields["payload"])
                    tenant=fields["tenant_id"]
                    if event.tenant_id!=tenant: raise ValueError("tenant mismatch")
                except Exception as exc:
                    print(f"discarding malformed telemetry {message_id}: {exc}",flush=True)
                    await redis.xack(STREAM,GROUP,message_id)
                    continue
                try:
                    await process(tenant,event)
                    await redis.xack(STREAM,GROUP,message_id)
                except Exception as exc:
                    print(f"event retry {message_id}: {type(exc).__name__}: {exc}",flush=True)
        except Exception as exc:
            print(f"worker retry: {type(exc).__name__}: {exc}",flush=True)
            await asyncio.sleep(2)


if __name__=="__main__": asyncio.run(run())
