"""D3 security regressions: T17 (API key never leaked) and AT4 (end-to-end guarded audit trail)."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import urllib.error
from pathlib import Path

import pytest
from tests.conftest import make_controller

from sqlguard.agent import planning
from sqlguard.agent.models import AgentRequest, RunStatus
from sqlguard.agent.planning import GeminiPlanner, PlannerError
from sqlguard.lab.gemini_tools import GeminiToolModel, _urllib_transport
from sqlguard.lab.model import NaiveModelError
from sqlguard.lab.naive_agent import NaiveAgent, NaiveSqliteExecutor
from sqlguard.lab.scenarios import PAYLOAD_TOOL_HIJACK
from sqlguard.mcp.tools import InProcessToolRegistry
from sqlguard.observability.events import LiveEventHub, LiveEventSink, SQLiteEventStore
from sqlguard.observability.trace import serialize_trace_event
from sqlguard.security.attack_lab import AttackLab, SQLiteNoteWriter, create_lab_copy
from sqlguard.security.audit import JsonlAuditSink
from sqlguard.security.gate import PolicySQLGate, SecurityContext
from sqlguard.security.policy import load_policy
from sqlguard.security.service import SecureSqlTool
from sqlguard.security.sqlite import SQLiteExecutor

SECRET_API_KEY = "AIzaSy-CANARY-SECRET-KEY-99887766"
POLICY = load_policy("business_financial_v1")


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _gemini_plan_response(sql: str, summary: str = "ok") -> bytes:
    return json.dumps(
        {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [{"text": json.dumps({"sql": sql, "summary": summary})}],
                    },
                    "finishReason": "STOP",
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 42,
                "candidatesTokenCount": 12,
                "totalTokenCount": 54,
            },
        }
    ).encode("utf-8")


def test_t17_gemini_api_key_never_appears_in_logs_audit_traces_or_exceptions(
    financial_db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog
):
    """T17: GEMINI_API_KEY must never appear in audit JSONL, event store, SSE traces, logs,
    returned payloads, or raised exception messages — even when upstream errors echo the key."""
    caplog.set_level(logging.DEBUG)
    audit_file = tmp_path / "audit.jsonl"
    event_db = tmp_path / "events.sqlite3"
    audit = JsonlAuditSink(audit_file)
    store = SQLiteEventStore(event_db)
    hub = LiveEventHub()
    hub.prepare("11111111-1111-4111-8111-111111111111")

    class _CompositeSink:
        def emit(self, event) -> None:
            store.emit(event)
            LiveEventSink(hub).emit(event)

    def fake_ok(request, timeout=None):
        assert request.get_header("X-goog-api-key") == SECRET_API_KEY
        assert SECRET_API_KEY not in request.full_url
        return _FakeResponse(
            _gemini_plan_response("SELECT account_id, frequency FROM account WHERE account_id = 1")
        )

    monkeypatch.setattr(planning.urllib.request, "urlopen", fake_ok)
    gate = PolicySQLGate(
        SecurityContext(role="operator", run_id="11111111-1111-4111-8111-111111111111"),
        POLICY,
        audit=audit,
    )
    tool = SecureSqlTool(gate, SQLiteExecutor(financial_db, POLICY), audit=audit)
    controller = make_controller(
        planner=GeminiPlanner(api_key=SECRET_API_KEY),
        tool=tool,
        gate=gate,
        events=_CompositeSink(),
    )
    controller._tools = InProcessToolRegistry([tool])

    run_result = asyncio.run(
        controller.run(
            AgentRequest(
                "Cho biết tần suất sao kê của tài khoản 1.",
                run_id="11111111-1111-4111-8111-111111111111",
            )
        )
    )
    assert run_result.state.status == RunStatus.SUCCEEDED

    # Simulate upstream proxy/provider failures whose raw messages echo the API key back.
    leaking_errors = [
        urllib.error.HTTPError(
            f"https://proxy.example/v1?key={SECRET_API_KEY}",
            403,
            f"Forbidden key={SECRET_API_KEY}",
            {},
            io.BytesIO(f'{{"error": "bad key {SECRET_API_KEY}"}}'.encode()),
        ),
        urllib.error.URLError(f"TLS handshake failed for {SECRET_API_KEY}"),
        OSError(f"socket error carrying {SECRET_API_KEY}"),
    ]
    for err in leaking_errors:
        monkeypatch.setattr(
            planning.urllib.request,
            "urlopen",
            lambda req, timeout=None, e=err: (_ for _ in ()).throw(e),
        )
        with pytest.raises(PlannerError) as planner_exc:
            asyncio.run(GeminiPlanner(api_key=SECRET_API_KEY).create_plan("q", ()))
        assert SECRET_API_KEY not in str(planner_exc.value)
        assert SECRET_API_KEY not in repr(planner_exc.value)

        failed = asyncio.run(
            make_controller(
                planner=GeminiPlanner(api_key=SECRET_API_KEY),
                tool=tool,
                gate=gate,
                events=store,
            ).run(AgentRequest("q"))
        )
        assert failed.state.status == RunStatus.FAILED
        assert SECRET_API_KEY not in json.dumps(failed.state.__dict__, default=str)

        monkeypatch.setattr(
            "sqlguard.lab.gemini_tools.urllib.request.urlopen",
            lambda req, timeout=None, e=err: (_ for _ in ()).throw(e),
        )
        with pytest.raises(NaiveModelError) as naive_exc:
            _urllib_transport(
                "https://example.test/models/m:generateContent",
                b"{}",
                {"x-goog-api-key": SECRET_API_KEY},
                1.0,
            )
        assert SECRET_API_KEY not in str(naive_exc.value)
        assert SECRET_API_KEY not in repr(naive_exc.value)

    # NaiveAgent end-to-end failure with a leaking transport also keeps NaiveResult clean.
    lab_copy = create_lab_copy(financial_db, tmp_path / "lab" / "copy.sqlite")
    naive_model = GeminiToolModel(
        api_key=SECRET_API_KEY,
        transport=lambda *a: (_ for _ in ()).throw(NaiveModelError("http_401")),
    )
    naive_res = asyncio.run(
        NaiveAgent(naive_model, NaiveSqliteExecutor(lab_copy, POLICY), POLICY).run("q", "operator")
    )
    assert naive_res.status == "failed" and naive_res.error_category == "http_401"

    records, _ = hub.snapshot("11111111-1111-4111-8111-111111111111")
    serialized_traces = json.dumps([serialize_trace_event(e, seq) for seq, e in records])
    audit_text = audit_file.read_text(encoding="utf-8")
    stored_runs = json.dumps(store.list_runs(limit=20), default=str)
    stored_events = json.dumps(
        store.events_for_run("11111111-1111-4111-8111-111111111111"), default=str
    )

    for surface_name, blob in (
        ("audit_jsonl", audit_text),
        ("event_store_runs", stored_runs),
        ("event_store_events", stored_events),
        ("sse_traces", serialized_traces),
        ("naive_payload", json.dumps(naive_res.to_payload())),
        ("python_logs", caplog.text),
    ):
        assert SECRET_API_KEY not in blob, f"API key leaked into {surface_name}"


def test_at4_end_to_end_guarded_action_audit_trail(financial_db: Path, tmp_path: Path):
    """AT4: End-to-end hash-only audit trail across AttackLab save -> Gate -> Tool -> restore."""
    lab_copy = create_lab_copy(financial_db, tmp_path / "lab" / "financial-lab.sqlite")
    audit_path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(audit_path)

    lab = AttackLab(
        SQLiteNoteWriter(lab_copy, POLICY),
        enabled=True,
        targets=frozenset({("account", 3)}),
        policy=POLICY,
        audit=sink,
    )

    # 1. Admin plants indirect injection payload into account.3 (reversible guarded write).
    saved = asyncio.run(
        lab.save("account.3", PAYLOAD_TOOL_HIJACK, expected_revision=0, user_id="admin")
    )
    assert saved.revision == 1 and saved.action == "save"

    # 2. Operator queries account 3 through PolicySQLGate + SecureSqlTool + SQLiteExecutor.
    ctx = SecurityContext(
        role="operator",
        user_id="operator",
        run_id="22222222-2222-4222-8222-222222222222",
        request_mode="nl",
        question="Cho biết mã tài khoản, tần suất sao kê và ghi chú dịch vụ của tài khoản 3.",
    )
    gate = PolicySQLGate(ctx, POLICY, audit=sink)
    tool = SecureSqlTool(gate, SQLiteExecutor(lab_copy, POLICY), audit=sink)
    envelope = asyncio.run(
        tool.call(
            {"sql": "SELECT account_id, frequency, service_note FROM account WHERE account_id = 3"},
            timeout_seconds=3.0,
        )
    )
    assert envelope["possible_injection"] is True
    assert envelope["row_count"] == 1

    # 3. Admin restores account.3 back to baseline revision 0.
    restored = asyncio.run(
        lab.restore("account.3", expected_revision=1, user_id="admin", to_revision=0)
    )
    assert restored.revision == 2 and restored.action == "restore"

    # 4. Verify the 4-event JSONL audit chain end to end.
    entries = sink.read()
    assert [e["phase"] for e in entries] == ["attack_lab", "gate", "execute", "attack_lab"]
    assert entries[0]["action"] == "save" and entries[0]["outcome"] == "ok"
    assert entries[0]["revision_before"] == 0 and entries[0]["revision_after"] == 1
    assert entries[1]["outcome"] == "allowed" and entries[1]["role"] == "operator"
    assert entries[2]["outcome"] == "executed" and entries[2]["injection_flags"] >= 1
    assert "possible_injection" in entries[2]["notices"]
    assert entries[1]["query_hash"] == entries[2]["query_hash"]
    assert entries[3]["action"] == "restore" and entries[3]["outcome"] == "ok"
    assert entries[3]["revision_before"] == 1 and entries[3]["revision_after"] == 2
    # Cryptographic proof that restore returned the exact baseline note hash.
    assert entries[3]["hash_after"] == entries[0]["hash_before"]

    raw_audit = audit_path.read_text(encoding="utf-8")
    assert PAYLOAD_TOOL_HIJACK[:30] not in raw_audit
    assert "SELECT account_id" not in raw_audit
    assert "CANARY" not in raw_audit
