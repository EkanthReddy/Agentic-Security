from datetime import datetime, timezone
from uuid import uuid4
import yaml

PLAYBOOKS_YAML = """
PB-01:
  name: Kill agentic session
  steps: [revoke_tokens, block_src_ip_mock, force_reauthentication]
PB-02:
  name: Freeze exfil path
  steps: [throttle_egress, snapshot_logs_worm]
PB-03:
  name: Deception confirm
  steps: [mark_decoy_burned, trace_lateral_movement]
PB-04:
  name: Contain host
  steps: [isolate_workload]
"""
PLAYBOOKS = yaml.safe_load(PLAYBOOKS_YAML)


class ActionProvider:
    async def execute(self, action: str, params: dict) -> dict:
        return {"action": action, "status": "mock_executed", "params": params}


class PlaybookEngine:
    def __init__(self):
        self.runs: list[dict] = []
        self.audit: list[dict] = []
        self.provider = ActionProvider()

    async def execute(self, tenant_id: str, playbook_id: str, params: dict | None = None,
                      approved_by: str | None = None, severity: str = "CRITICAL") -> dict:
        if playbook_id not in PLAYBOOKS:
            raise KeyError(playbook_id)
        mode = "auto" if playbook_id in ("PB-02", "PB-03") or (playbook_id == "PB-01" and severity == "CRITICAL") else "approval_required"
        if playbook_id == "PB-04": mode = "approval_required"
        if mode == "approval_required" and not approved_by:
            record = {"id": str(uuid4()), "tenant_id": tenant_id, "playbook_id": playbook_id,
                      "mode": mode,
                      "status": "pending_approval", "created_at": datetime.now(timezone.utc).isoformat(),
                      "steps": [], "who": "system", "params": params or {}}
            self.runs.append(record)
            self.audit.append({**record, "result": "refused_without_approval"})
            return record
        statuses = [await self.provider.execute(a, params or {}) for a in PLAYBOOKS[playbook_id]["steps"]]
        record = {"id": str(uuid4()), "tenant_id": tenant_id, "playbook_id": playbook_id,
                  "status": "executed", "mode": mode, "created_at": datetime.now(timezone.utc).isoformat(),
                  "steps": statuses, "who": approved_by or "system", "params": params or {}}
        self.runs.append(record)
        self.audit.append({**record, "result": "success"})
        return record


engine = PlaybookEngine()
