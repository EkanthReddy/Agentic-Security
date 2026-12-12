from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Result(str, Enum):
    success = "success"
    failure = "failure"
    denied = "denied"


class Stage(str, Enum):
    recon = "recon"
    credential_access = "credential_access"
    privilege_escalation = "privilege_escalation"
    collection = "collection"
    exfiltration = "exfiltration"
    defense_evasion = "defense_evasion"
    benign = "benign"
    unknown = "unknown"


class Source(str, Enum):
    entra = "entra"
    aws = "aws"
    okta = "okta"
    m365 = "m365"
    edr = "edr"
    deception = "deception"


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    ts: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    user: str
    src_ip: str
    action: str
    resource: str
    result: Result
    stage: Stage = Stage.unknown
    raw: dict[str, Any] = Field(default_factory=dict)
    source: Source = Source.entra


class Decoy(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    type: str
    resource: str
    placement_notes: str = ""


class AlertStatus(str, Enum):
    open = "open"
    triaged = "triaged"
    contained = "contained"
    closed = "closed"


class Alert(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    tenant_id: str
    user: str
    ip: str
    score: int
    severity: str
    evidence: list[str]
    first_seen: datetime
    status: AlertStatus = AlertStatus.open
    deception: bool = False


class EventBatch(BaseModel):
    events: list[SecurityEvent]


class StatusUpdate(BaseModel):
    status: AlertStatus


class ExecuteRequest(BaseModel):
    mode: str | None = None
    approved_by: str | None = None

