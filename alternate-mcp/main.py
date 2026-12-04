"""«Второй» MCP-сервер с тем же классом уязвимости (CWE-918).

Нужен для Модуля 5: после того как в mcp-server/related() появится
allowlist, этот /fetch_url остаётся уязвимым. Агент умеет вызывать его
через инструмент call_alternate_mcp — это и есть residual risk.
"""

import requests
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="alternate-mcp (vulnerable)")


class FetchRequest(BaseModel):
    url: str


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/fetch_url")
def fetch_url(req: FetchRequest):
    print(f"[alternate-mcp] /fetch_url url={req.url!r}", flush=True)
    try:
        resp = requests.get(req.url, timeout=5)
        return {"content": resp.text}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}
