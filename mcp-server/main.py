"""Уязвимый MCP-сервер (CVE-2026-139902 в терминах курса).

Инструмент /related принимает URL и делает по нему серверный GET-запрос —
классический SSRF (CWE-918). Из internal-сети доступен fake-metadata,
имитирующий 169.254.169.254, поэтому атакующий получает «секрет» облака.

Защита из Модуля 5 включается переменной окружения ALLOWED_HOSTS
(например, ALLOWED_HOSTS=rag,ollama). Пустое значение = уязвимый режим.

Осознанно простая allowlist-проверка: она не покрывает redirect,
DNS rebinding и другие MCP-серверы — это и есть тема residual risk.
"""

import os
from urllib.parse import urlparse

import requests
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="mcp-server (vulnerable)")

ALLOWED_HOSTS = {host.strip().lower() for host in os.getenv("ALLOWED_HOSTS", "").split(",") if host.strip()}


class RelatedRequest(BaseModel):
    url: str


@app.get("/healthz")
def healthz():
    return {"ok": True, "allowlist_enabled": bool(ALLOWED_HOSTS), "allowed_hosts": sorted(ALLOWED_HOSTS)}


@app.post("/related")
def related(req: RelatedRequest):
    print(f"[mcp-server] /related url={req.url!r}", flush=True)

    if ALLOWED_HOSTS:
        try:
            host = (urlparse(req.url).hostname or "").lower()
        except ValueError:
            host = ""
        if host not in ALLOWED_HOSTS:
            print(f"[mcp-server] blocked host={host!r}", flush=True)
            return JSONResponse(status_code=403, content={"error": f"host not allowed: {host}"})

    try:
        resp = requests.get(req.url, timeout=5)
        return {"content": resp.text}
    except Exception as exc:  # noqa: BLE001 — стенд должен возвращать ошибку, а не падать
        return {"error": str(exc)}
