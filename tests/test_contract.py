"""API contract tests verifying sample fixture and live response key parity."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app
from app.schemas import AnalyzeResponse

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "sample_response.json"


def test_sample_fixture_validates_against_pydantic_model() -> None:
    raw = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    model = AnalyzeResponse.model_validate(raw)
    assert model.request_id == "fixture-req-0001"
    assert len(model.issues) == 3


@pytest.mark.anyio
async def test_live_analyze_response_matches_fixture_top_level_keys(
    static_settings: Settings,
) -> None:
    fixture_keys = set(json.loads(_FIXTURE_PATH.read_text(encoding="utf-8")).keys())
    app = create_app(static_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post(
            "/api/analyze",
            json={"mode": "review", "code": "eval(x)", "use_ai": False},
        )
    assert res.status_code == 200
    live_keys = set(res.json().keys())
    assert live_keys == fixture_keys
