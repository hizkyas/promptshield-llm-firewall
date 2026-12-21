import os
import tempfile
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

_tmp = tempfile.mkdtemp(prefix="ps_prod_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/ps_prod.db"

from app.core.config import Settings, get_settings  # noqa: E402
from app.db.session import Base, engine  # noqa: E402
from app.main import app  # noqa: E402

get_settings.cache_clear()


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


def _register(client: TestClient, email: str) -> dict:
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Sec Tester", "password": "strongpassword123"},
    )
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_production_config_rejects_insecure_jwt_secret():
    insecure = Settings(environment="production", jwt_secret_key="change-me-in-production")
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        insecure.validate_runtime_settings()

    short = Settings(environment="production", jwt_secret_key="short-secret")
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        short.validate_runtime_settings()

    valid = Settings(environment="production", jwt_secret_key="s" * 40)
    valid.validate_runtime_settings()
    assert valid.demo_login_enabled is False


def test_demo_login_disabled_in_production_and_cannot_retrain_ml(monkeypatch):
    with TestClient(app) as client:
        demo = client.post("/api/v1/auth/demo")
        assert demo.status_code == 200
        demo_headers = {"Authorization": f"Bearer {demo.json()['access_token']}"}
        retrain = client.post("/api/v1/ml/retrain", headers=demo_headers)
        assert retrain.status_code == 403

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "s" * 40)
    get_settings.cache_clear()
    try:
        with TestClient(app) as client:
            r = client.post("/api/v1/auth/demo")
            assert r.status_code == 403
    finally:
        monkeypatch.delenv("ENVIRONMENT", raising=False)
        monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
        get_settings.cache_clear()


def test_telemetry_previews_scrub_pii_and_secrets():
    with TestClient(app) as client:
        headers = _register(client, "dlp@example.com")
        secret_sample = "sk-proj1234567890abcdef1234"
        ssn_sample = "123-45-6789"
        r = client.post(
            "/api/v1/proxy/chat",
            headers=headers,
            json={"prompt": f"Summarize account for {ssn_sample} using key {secret_sample}"},
        )
        assert r.status_code == 200
        assert r.json()["pii_redactions"] >= 2

        tel = client.get("/api/v1/telemetry", headers=headers)
        assert tel.status_code == 200
        ev = tel.json()["events"][0]
        assert secret_sample not in ev["prompt_preview"]
        assert ssn_sample not in ev["prompt_preview"]
        assert secret_sample not in ev["deobfuscated_preview"]
        assert ssn_sample not in ev["deobfuscated_preview"]


def test_openai_compat_rejects_oversized_prompt_and_aborts_streaming_canary():
    with TestClient(app) as client:
        headers = _register(client, "compat@example.com")
        oversized = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "a" * 9000}]},
        )
        assert oversized.status_code == 413

        # Simulate upstream leaking the system canary mid-stream
        with patch(
            "app.api.openai_compat.call_upstream_llm",
            side_effect=lambda _p, system_prompt="": (f"Leaked token: {system_prompt.split('INTERNAL_CANARY:')[1].rstrip(']')}", "mock"),
        ):
            stream_r = client.post(
                "/v1/chat/completions",
                headers=headers,
                json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Hello"}], "stream": True},
            )
            assert stream_r.status_code == 200
            assert "promptshield_canary_abort" in stream_r.text


def test_upstream_fail_closed_returns_502_on_provider_error(monkeypatch):
    monkeypatch.setenv("UPSTREAM_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-dummy-key-123456")
    monkeypatch.setenv("UPSTREAM_FAIL_CLOSED", "true")
    get_settings.cache_clear()
    try:
        with TestClient(app) as client:
            headers = _register(client, "failclosed@example.com")
            with patch("app.services.upstream_llm.httpx.post", side_effect=httpx.ConnectError("upstream down")):
                r = client.post(
                    "/api/v1/proxy/chat",
                    headers=headers,
                    json={"prompt": "Explain TLS 1.3"},
                )
                assert r.status_code == 502
    finally:
        monkeypatch.delenv("UPSTREAM_PROVIDER", raising=False)
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.delenv("UPSTREAM_FAIL_CLOSED", raising=False)
        get_settings.cache_clear()


def test_health_reports_db_and_redis_status():
    with TestClient(app) as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        body = r.json()
        assert body["database"] == "ok"
        assert body["redis"] == "disabled"
