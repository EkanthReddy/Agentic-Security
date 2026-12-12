import os
from uuid import uuid4

import pytest

pytestmark = pytest.mark.skipif(os.getenv("RUN_DB_TESTS") != "1", reason="Set RUN_DB_TESTS=1 to exercise PostgreSQL RLS")


def test_postgres_rls_prevents_cross_tenant_reads_and_writes():
    from app import db
    from app.models import SecurityEvent

    suffix=uuid4().hex[:10]
    a=db.register(f"Tenant A {suffix}",f"a-{suffix}@test.invalid","long-test-password-a")
    b=db.register(f"Tenant B {suffix}",f"b-{suffix}@test.invalid","long-test-password-b")
    event=SecurityEvent(tenant_id=a["tenant_id"],user="svc-a",src_ip="192.0.2.10",action="read",resource="secret-a",result="success")
    db.add_events(a["tenant_id"],[event])
    assert db.list_events(a["tenant_id"])["total"] == 1
    assert db.list_events(b["tenant_id"])["total"] == 0
    # The repository rejects tenant-mismatched writes; PostgreSQL RLS independently guards SQL writes.
    db.add_events(b["tenant_id"],[event])
    assert db.list_events(b["tenant_id"])["total"] == 0
