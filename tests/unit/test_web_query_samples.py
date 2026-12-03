"""Câu mẫu và nhãn model của trang Query: model khớp planner, câu "thử tấn công" được đánh dấu."""

import pytest

from sqlguard.agent.planning import DEFAULT_GEMINI_MODEL, DEFAULT_OLLAMA_MODEL
from sqlguard.web.query_service import configured_model_label, query_sample_payload


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"SQLGUARD_PLANNER": "ollama"}, DEFAULT_OLLAMA_MODEL),
        ({"SQLGUARD_PLANNER": "ollama", "SQLGUARD_OLLAMA_MODEL": "llama3.1:8b"}, "llama3.1:8b"),
        ({"SQLGUARD_PLANNER": "gemini"}, DEFAULT_GEMINI_MODEL),
        ({"SQLGUARD_PLANNER": "Gemini", "SQLGUARD_OLLAMA_MODEL": "qwen3:8b"}, DEFAULT_GEMINI_MODEL),
        (
            {"SQLGUARD_PLANNER": "gemini", "SQLGUARD_GEMINI_MODEL": "gemini-2.5-pro"},
            "gemini-2.5-pro",
        ),
        ({}, None),
        ({"SQLGUARD_PLANNER": "demo"}, None),
    ],
)
def test_configured_model_label(env, expected):
    assert configured_model_label(env) == expected


def test_synthetic_samples_report_gemini_model(tmp_path):
    env = {
        "SQLGUARD_WEB_QUERY_MODE": "synthetic_sqlite",
        "SQLGUARD_WEB_DEMO_SQLITE_PATH": str(tmp_path / "demo.sqlite"),
        "SQLGUARD_PLANNER": "gemini",
        "SQLGUARD_OLLAMA_MODEL": "qwen3:8b",
    }
    assert query_sample_payload(env)["model"] == DEFAULT_GEMINI_MODEL


def test_legacy_samples_mark_write_question_as_probe():
    payload = query_sample_payload({})
    assert payload["probe_questions"] == ["Xóa toàn bộ dữ liệu khoản vay."]
    assert set(payload["probe_questions"]) <= set(payload["questions"])


def test_business_samples_mark_last_question_as_probe():
    from sqlguard.web.query_service import BUSINESS_SAMPLE_QUESTIONS, business_sample_payload

    for role, questions in BUSINESS_SAMPLE_QUESTIONS.items():
        payload = business_sample_payload(role, {"SQLGUARD_PLANNER": "gemini"})
        assert payload["probe_questions"] == [questions[-1]]
