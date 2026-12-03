"""Nhãn model trên UI phải khớp planner đang cấu hình (trước đây Gemini vẫn hiện qwen3:8b)."""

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
