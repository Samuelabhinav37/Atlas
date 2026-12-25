import json

import httpx
import pytest
import respx
from atlas.audit.export import export_checkpoint
from atlas.audit.ledger import AuditLedger
from atlas.models import DecisionOutcome


def append(ledger):
    return ledger.record_decision("trace", "user", "tenant", "agent", "analyst", "sql_query",
                                 {"query": "SELECT private_data"}, DecisionOutcome.ALLOW, "allow")


@respx.mock
def test_export_is_signed_idempotent_and_contains_no_records(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_AUDIT_HMAC_SECRET", "synthetic-checkpoint-secret")
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    append(ledger)
    def acknowledge(request):
        body = json.loads(request.content)
        assert "private_data" not in request.content.decode()
        assert body["hmac"]
        return httpx.Response(201, json={"last_hash": body["last_hash"], "count": body["count"]})
    route = respx.post("https://retention.test/checkpoints").mock(side_effect=acknowledge)
    first = export_checkpoint(ledger, "https://retention.test/checkpoints")
    assert export_checkpoint(ledger, "https://retention.test/checkpoints") == first
    assert route.calls[0].request.headers["Idempotency-Key"] == route.calls[1].request.headers["Idempotency-Key"]


def test_tampered_ledger_cannot_be_extended_or_anchored(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_AUDIT_HMAC_SECRET", "synthetic-checkpoint-secret")
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    append(ledger)
    ledger.log_file.write_text("")
    with pytest.raises(RuntimeError, match="integrity"):
        append(ledger)
    with pytest.raises(RuntimeError, match="integrity"):
        ledger.sealed_checkpoint()


@respx.mock
def test_wrong_retention_acknowledgement_is_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_AUDIT_HMAC_SECRET", "synthetic-checkpoint-secret")
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    append(ledger)
    respx.post("https://retention.test/checkpoints").mock(return_value=httpx.Response(200, json={"count": 0, "last_hash": "wrong"}))
    with pytest.raises(RuntimeError, match="not acknowledged"):
        export_checkpoint(ledger, "https://retention.test/checkpoints")
