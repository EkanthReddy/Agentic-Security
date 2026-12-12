from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
import random

from .models import SecurityEvent


class BaseConnector(ABC):
    @abstractmethod
    async def fetch(self) -> list[SecurityEvent]: ...


class MockConnector(BaseConnector):
    async def fetch(self) -> list[SecurityEvent]:
        return generate_seed()


def generate_seed(tenant_id: str = "tenant-demo") -> list[SecurityEvent]:
    rng = random.Random(14)
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=24)
    users = ["svc-build", "svc-backup", "ops-analyst", "svc-monitor"]
    baseline = []
    for i in range(300):
        ts = start + timedelta(seconds=i * (24*3600/300) + rng.randint(0, 90))
        baseline.append(SecurityEvent(tenant_id=tenant_id, ts=ts, user=rng.choice(users),
            src_ip=f"10.20.{rng.randint(1,8)}.{rng.randint(2,240)}", action="read",
            resource=f"app/{rng.randint(1,8)}", result="success", stage="benign", source="entra"))
    attack_start = now.replace(hour=3, minute=12) if now.hour >= 3 else now.replace(hour=3, minute=12) - timedelta(days=1)
    attack = []
    resources = ["kv/canary-signing-key", "repo/decoy-infra", "app/decoy-supplier-portal", "vault/deploy", "storage/releases", "identity/roles"]
    stages = ["recon", "credential_access", "privilege_escalation", "collection", "exfiltration", "defense_evasion"]
    for i in range(33):
        ts = attack_start + timedelta(seconds=i*250)
        result = "failure" if i % 4 == 0 else "success"
        resource = resources[(i // 4) % len(resources)]
        if 12 <= i < 32:
            resource = f"storage/item-{i}"
        stage = stages[min(i // 5, len(stages)-1)]
        if i == 32:
            resource, stage = "kv/canary-signing-key", "credential_access"
        attack.append(SecurityEvent(tenant_id=tenant_id, ts=ts, user="svc-deploy-east",
            src_ip="45.155.204.117", action="enumerate" if stage == "recon" else "access",
            resource=resource, result=result, stage=stage,
            raw={"retry_sequence": i // 3}, source="deception" if i == 32 else "entra"))
    return sorted(baseline + attack, key=lambda e: e.ts)
