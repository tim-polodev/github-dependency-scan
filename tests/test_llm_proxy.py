import asyncio
import json
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from llm_proxy import app as proxy_app


def _make_request(method="POST", path="/providers/primary/v1/chat/completions", query="", headers=None, body=b""):
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    sent = {"done": False}

    async def receive():
        if not sent["done"]:
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query.encode("latin-1"),
        "headers": raw_headers,
    }
    return Request(scope, receive)


def _write_config(tmp_path):
    cfg = {
        "providers": {
            "primary": {
                "upstream_base_url": "https://api.example.com",
                "api_key_env": "PRIMARY_API_KEY",
                "auth_header": "Authorization",
                "auth_prefix": "Bearer ",
                "allowed_models": ["gpt-allowed"],
            }
        }
    }
    path = tmp_path / "providers.json"
    path.write_text(json.dumps(cfg))
    return str(path)


def test_proxy_health_lists_providers(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_PROXY_CONFIG_PATH", _write_config(tmp_path))
    res = asyncio.run(proxy_app.health())
    assert res == {"status": "ok", "providers": ["primary"]}


def test_proxy_rejects_unknown_provider_and_traversal(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_PROXY_CONFIG_PATH", _write_config(tmp_path))
    with pytest.raises(HTTPException) as exc1:
        asyncio.run(proxy_app.proxy_provider_request("unknown", "v1/chat/completions", _make_request()))
    assert exc1.value.status_code == 404

    with pytest.raises(HTTPException) as exc2:
        asyncio.run(proxy_app.proxy_provider_request("primary", "../admin/secrets", _make_request()))
    assert exc2.value.status_code == 400


def test_proxy_enforces_model_allowlist(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_PROXY_CONFIG_PATH", _write_config(tmp_path))
    monkeypatch.setenv("PRIMARY_API_KEY", "sk-real-secret")
    req = _make_request(
        headers={"content-type": "application/json"},
        body=json.dumps({"model": "gpt-forbidden", "messages": []}).encode("utf-8"),
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(proxy_app.proxy_provider_request("primary", "v1/chat/completions", req))
    assert exc.value.status_code == 403


def test_proxy_strips_incoming_auth_injects_real_key_and_streams(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_PROXY_CONFIG_PATH", _write_config(tmp_path))
    monkeypatch.setenv("PRIMARY_API_KEY", "sk-real-upstream-secret")

    captured = {}

    class FakeResp:
        status_code = 200
        headers = {"content-type": "text/event-stream"}

        def iter_content(self, chunk_size=8192):
            yield b"data: chunk1\n\n"
            yield b"data: [DONE]\n\n"

        def close(self):
            captured["closed"] = True

    def fake_request(**kwargs):
        captured.update(kwargs)
        return FakeResp()

    monkeypatch.setattr(proxy_app.requests, "request", fake_request)
    req = _make_request(
        headers={
            "content-type": "application/json",
            "authorization": "Bearer proxy-managed",
            "x-api-key": "should-be-stripped",
            "cookie": "session=bad",
        },
        body=json.dumps({"model": "gpt-allowed", "stream": True}).encode("utf-8"),
    )

    resp = asyncio.run(proxy_app.proxy_provider_request("primary", "v1/chat/completions", req))
    assert resp.status_code == 200
    assert captured["url"] == "https://api.example.com/v1/chat/completions"
    assert captured["allow_redirects"] is False
    assert captured["headers"]["Authorization"] == "Bearer sk-real-upstream-secret"
    assert "x-api-key" not in {k.lower() for k in captured["headers"]}
    assert "cookie" not in {k.lower() for k in captured["headers"]}

    async def _collect():
        chunks = []
        async for c in resp.body_iterator:
            chunks.append(c)
        return b"".join(chunks)

    assert asyncio.run(_collect()) == b"data: chunk1\n\ndata: [DONE]\n\n"
    assert captured["closed"] is True
