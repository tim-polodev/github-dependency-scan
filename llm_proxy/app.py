"""
llm_proxy.app — In-cluster zero-secret LLM egress proxy.

Holds upstream AI provider API keys so sandboxed ai-agent-loop containers
never receive real credentials in their environment.
"""
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("llm_proxy")

_STRIPPED_REQUEST_HEADERS = frozenset({
    "authorization",
    "x-api-key",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
})
_HOP_BY_HOP_RESPONSE_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
})


def load_providers_config(config_path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    path = config_path or os.getenv("LLM_PROXY_CONFIG_PATH", "/etc/llm-proxy/providers.json")
    if not path or not os.path.isfile(path):
        logger.warning("LLM proxy config file not found at '%s'; serving empty provider map.", path)
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception as exc:
        logger.error("Failed to parse LLM proxy config '%s': %s", path, exc)
        return {}

    providers = raw.get("providers") if isinstance(raw, dict) and "providers" in raw else raw
    if not isinstance(providers, dict):
        return {}

    cleaned: Dict[str, Dict[str, Any]] = {}
    for pid, cfg in providers.items():
        if not isinstance(cfg, dict) or not pid:
            continue
        base_url = str(cfg.get("upstream_base_url") or "").strip().rstrip("/")
        api_key_env = str(cfg.get("api_key_env") or "").strip()
        if not base_url or not api_key_env:
            continue
        allowed_raw = cfg.get("allowed_models")
        allowed_models: List[str] = []
        if isinstance(allowed_raw, list):
            allowed_models = [str(m).strip() for m in allowed_raw if str(m).strip()]
        cleaned[str(pid)] = {
            "upstream_base_url": base_url,
            "api_key_env": api_key_env,
            "auth_header": str(cfg.get("auth_header") or "Authorization").strip() or "Authorization",
            "auth_prefix": "Bearer " if cfg.get("auth_prefix") is None else str(cfg.get("auth_prefix")),
            "allowed_models": allowed_models,
        }
    return cleaned


def _validate_subpath(subpath: str) -> str:
    raw = str(subpath or "")
    if (
        "\\" in raw
        or "://" in raw
        or "//" in raw
        or "\x00" in raw
        or "\r" in raw
        or "\n" in raw
    ):
        raise HTTPException(status_code=400, detail="Invalid request path.")
    parts = raw.lstrip("/").split("/") if raw.lstrip("/") else []
    if any(part in ("..", ".") for part in parts):
        raise HTTPException(status_code=400, detail="Path traversal is not allowed.")
    return "/".join(parts)


def _validate_upstream_url(base_url: str) -> None:
    parsed = urlparse(base_url)
    allow_http = os.getenv("LLM_PROXY_ALLOW_HTTP_UPSTREAM", "false").lower() == "true"
    if parsed.scheme == "https" and parsed.netloc:
        return
    if allow_http and parsed.scheme == "http" and parsed.netloc:
        return
    raise HTTPException(status_code=500, detail="Upstream provider URL must use HTTPS.")


def _extract_model(body: bytes, content_type: str) -> Optional[str]:
    if not body or "json" not in (content_type or "").lower():
        return None
    try:
        payload = json.loads(body.decode("utf-8"))
    except Exception:
        return None
    if isinstance(payload, dict) and payload.get("model") is not None:
        return str(payload["model"]).strip() or None
    return None


def _build_upstream_headers(incoming: Dict[str, str], auth_header: str, auth_prefix: str, api_key: str) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    auth_header_lower = auth_header.lower()
    for key, val in incoming.items():
        k_lower = key.lower()
        if k_lower in _STRIPPED_REQUEST_HEADERS or k_lower == auth_header_lower:
            continue
        headers[key] = val
    headers[auth_header] = f"{auth_prefix}{api_key}"
    return headers


app = FastAPI(title="Dependency-Check LLM Egress Proxy", version="1.0.0")


@app.get("/health")
async def health() -> Dict[str, Any]:
    providers = load_providers_config()
    return {"status": "ok", "providers": sorted(providers.keys())}


@app.api_route("/providers/{provider_id}/{subpath:path}", methods=["GET", "POST"])
async def proxy_provider_request(provider_id: str, subpath: str, request: Request):
    providers = load_providers_config()
    provider = providers.get(provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider '{provider_id}'.")

    clean_subpath = _validate_subpath(subpath)
    _validate_upstream_url(provider["upstream_base_url"])

    body = await request.body()
    content_type = request.headers.get("content-type", "")
    model = _extract_model(body, content_type)
    allowed_models = provider.get("allowed_models") or []
    if model and allowed_models and model not in allowed_models:
        raise HTTPException(status_code=403, detail=f"Model '{model}' is not allowed for provider '{provider_id}'.")

    api_key = os.getenv(provider["api_key_env"], "")
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail=f"Provider '{provider_id}' credential environment variable is not configured.",
        )

    target_url = f"{provider['upstream_base_url']}/{clean_subpath}" if clean_subpath else provider["upstream_base_url"]
    if request.url.query:
        target_url = f"{target_url}?{request.url.query}"

    upstream_headers = _build_upstream_headers(
        dict(request.headers),
        provider["auth_header"],
        provider["auth_prefix"],
        api_key,
    )

    started = time.monotonic()
    try:
        upstream_resp = requests.request(
            method=request.method,
            url=target_url,
            headers=upstream_headers,
            data=body if body else None,
            stream=True,
            timeout=(10, 300),
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        duration_ms = round((time.monotonic() - started) * 1000, 1)
        logger.warning(
            json.dumps({
                "provider_id": provider_id,
                "subpath": clean_subpath,
                "model": model or "",
                "status_code": 502,
                "duration_ms": duration_ms,
                "error": type(exc).__name__,
            })
        )
        raise HTTPException(status_code=502, detail=f"Upstream request failed: {type(exc).__name__}")

    duration_ms = round((time.monotonic() - started) * 1000, 1)
    logger.info(
        json.dumps({
            "provider_id": provider_id,
            "subpath": clean_subpath,
            "model": model or "",
            "status_code": upstream_resp.status_code,
            "duration_ms": duration_ms,
        })
    )

    response_headers = {
        k: v
        for k, v in upstream_resp.headers.items()
        if k.lower() not in _HOP_BY_HOP_RESPONSE_HEADERS
    }

    def _stream_chunks():
        try:
            for chunk in upstream_resp.iter_content(chunk_size=8192):
                if chunk:
                    yield chunk
        finally:
            upstream_resp.close()

    media_type = upstream_resp.headers.get("content-type")
    return StreamingResponse(
        _stream_chunks(),
        status_code=upstream_resp.status_code,
        headers=response_headers,
        media_type=media_type,
    )
