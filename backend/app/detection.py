from collections import defaultdict
from datetime import timedelta
from statistics import mean, pstdev
from uuid import NAMESPACE_URL, uuid5

from .models import Alert, SecurityEvent

DEFAULT_THRESHOLDS = {"R1": 30, "R2": 25, "R3": 20, "R4": 25, "alert": 60}


def detect(events: list[SecurityEvent], decoy_resources: set[str] | None = None,
           thresholds: dict[str, int] | None = None) -> list[Alert]:
    """Deterministic behavioral session scoring; no seed or IOC pattern matching."""
    t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    decoys = decoy_resources or set()
    sessions: dict[tuple[str, str], list[SecurityEvent]] = defaultdict(list)
    for event in events:
        sessions[(event.tenant_id, event.user)].append(event)
    alerts = []
    attack_stages = {"recon", "credential_access", "privilege_escalation", "collection", "exfiltration", "defense_evasion"}
    for (tenant, user), session in sessions.items():
        session.sort(key=lambda e: e.ts)
        # Rolling 24-hour sessionization; split only after a 24-hour idle gap.
        windows: list[list[SecurityEvent]] = []
        for event in session:
            if not windows or event.ts - windows[-1][-1].ts > timedelta(hours=24):
                windows.append([event])
            else:
                windows[-1].append(event)
        for window in windows:
            evidence: list[str] = []
            score = 0
            stages = {e.stage.value for e in window} & attack_stages
            span = (window[-1].ts - window[0].ts).total_seconds()
            if len(stages) >= 3 and span < 3 * 3600:
                score += t["R1"]
                evidence.append(f"R1 Compressed kill chain: {len(stages)} attack stages in {span/60:.1f} minutes (+{t['R1']}).")
            gaps = [(b.ts-a.ts).total_seconds() for a, b in zip(window, window[1:])]
            cv = pstdev(gaps) / mean(gaps) if len(gaps) > 1 and mean(gaps) > 0 else 9
            if len(window) > 10 and cv < 0.25:
                score += t["R2"]
                evidence.append(f"R2 Inhuman timing: {len(window)} events with {cv:.2f} inter-event gap CV (+{t['R2']}).")
            if len(window) > 15 and len({e.resource for e in window}) / len(window) > 0.45:
                score += t["R3"]
                evidence.append(f"R3 Breadth-first enumeration: {len({e.resource for e in window})} resources across {len(window)} events (+{t['R3']}).")
            pairs = 0
            by_resource: dict[str, list[SecurityEvent]] = defaultdict(list)
            for e in window:
                by_resource[e.resource].append(e)
            for resource_events in by_resource.values():
                for a, b in zip(resource_events, resource_events[1:]):
                    if a.result.value in ("failure", "denied") and b.result.value == "success" and (b.ts-a.ts).total_seconds() <= 180:
                        pairs += 1
            if pairs >= 4:
                score += t["R4"]
                evidence.append(f"R4 Self-correcting retries: {pairs} fail-to-success pairs on the same resource within 180 seconds (+{t['R4']}).")
            touches = [e for e in window if e.resource in decoys or e.source.value == "deception"]
            if touches:
                score = 100
                evidence.append(f"Deception override: identity touched registered decoy {touches[0].resource}; score set to 100 (CRITICAL).")
            if score >= t["alert"]:
                severity = "CRITICAL" if score >= 90 else "HIGH" if score >= 75 else "MEDIUM"
                alert_id = str(uuid5(NAMESPACE_URL, f"sentinelx:{tenant}:{user}:{window[0].ts.isoformat()}"))
                alerts.append(Alert(id=alert_id, tenant_id=tenant, user=user, ip=window[-1].src_ip,
                                    score=min(score, 100), severity=severity, evidence=evidence,
                                    first_seen=window[0].ts, deception=bool(touches)))
    return alerts
