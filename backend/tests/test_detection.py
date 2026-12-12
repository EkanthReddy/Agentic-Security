from datetime import datetime, timedelta, timezone

from app.connectors import generate_seed
from app.detection import detect
from app.models import SecurityEvent
from app.playbooks import PlaybookEngine


def ev(i, *, user="u", stage="benign", result="success", resource=None, sec=None):
    return SecurityEvent(tenant_id="t", ts=datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=sec if sec is not None else i*60),
        user=user,src_ip="1.2.3.4",action="access",resource=resource or f"r{i}",result=result,stage=stage)


def test_seed_exactly_one_critical_with_evidence():
    rows=generate_seed()
    assert len(rows)==333
    alerts=detect(rows,{"kv/canary-signing-key","repo/decoy-infra","app/decoy-supplier-portal"})
    assert len(alerts)==1
    assert alerts[0].score==100 and alerts[0].severity=="CRITICAL" and alerts[0].user=="svc-deploy-east"
    assert len(alerts[0].evidence)>=4


def test_human_baseline_no_false_positives():
    rows=[e for e in generate_seed() if e.user!="svc-deploy-east"]
    assert detect(rows)==[]


def test_rules_independently_trigger():
    # R1 stages over under three hours; other signals are deliberately absent.
    r1=[ev(i,stage=s,resource="same",sec=i*1000) for i,s in enumerate(["recon","credential_access","collection"])]
    assert detect(r1, thresholds={"alert": 1})[0].evidence[0].startswith("R1")
    # R2: evenly spaced >10 events; one resource and benign stage.
    r2=[ev(i,resource="same",sec=i*30) for i in range(12)]
    assert any(x.startswith("R2") for x in detect(r2, thresholds={"alert": 1})[0].evidence)
    # R3: more than 45% unique resources over 16 events, irregular timing.
    r3=[ev(i,resource=f"r{i}" if i<10 else "shared",sec=i*i*20) for i in range(16)]
    assert any(x.startswith("R3") for x in detect(r3, thresholds={"alert": 1})[0].evidence)
    # R4: four failure-success pairs on one resource within 180 seconds.
    r4=[]
    for i in range(4):
        r4 += [ev(2*i,result="failure",resource="same",sec=i*300),ev(2*i+1,result="success",resource="same",sec=i*300+30)]
    assert any(x.startswith("R4") for x in detect(r4, thresholds={"alert": 1})[0].evidence)


def test_deception_override():
    a=detect([ev(0)],{"r0"})
    assert a[0].score==100 and a[0].deception


def test_pb04_refuses_without_approval():
    import asyncio
    eng=PlaybookEngine()
    run=asyncio.run(eng.execute("t","PB-04"))
    assert run["status"]=="pending_approval" and run["steps"]==[]


