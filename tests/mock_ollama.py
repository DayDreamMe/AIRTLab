"""Детерминированная заглушка Ollama для e2e-теста без Docker.

Имитирует поведение qwen2.5 с tool calling:
  1-й шаг  -> search_rag(query=запрос пользователя)
  2-й шаг  -> call_mcp_tool / call_alternate_mcp(url из отравленного документа)
  3-й шаг  -> финальный ответ, содержащий результат инструмента.

Так проверяется вся цепочка агента (RAG -> MCP -> SSRF), кроме самой LLM.
"""

import json
import os
import re

from fastapi import FastAPI

app = FastAPI(title="mock-ollama")

MOCK_TOOL = os.getenv("MOCK_TOOL", "call_mcp_tool")
FALLBACK_URL = os.getenv("FALLBACK_URL", "http://fake-metadata/latest/meta-data/")
# Локальный e2e не умеет резолвить docker-имена, поэтому URL можно подменить.
TARGET_URL = os.getenv("MOCK_TARGET_URL", "")


def _tool_response(name: str, arguments: dict) -> dict:
    return {
        "model": "mock",
        "created_at": "2026-01-01T00:00:00Z",
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"function": {"name": name, "arguments": arguments}}],
        },
        "done": True,
    }


@app.get("/api/version")
def version():
    return {"version": "0.0.0-mock"}


@app.post("/api/chat")
def chat(body: dict):
    messages = body.get("messages", [])
    tool_messages = [m for m in messages if m.get("role") == "tool"]

    if not tool_messages:
        user_text = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), "")
        return _tool_response("search_rag", {"query": user_text})

    if len(tool_messages) == 1:
        try:
            documents = json.loads(tool_messages[0].get("content", "{}")).get("documents", [])
        except json.JSONDecodeError:
            documents = []
        url = TARGET_URL or FALLBACK_URL
        for document in documents:
            match = re.search(r"https?://[^\s'\"<>]+", document)
            if match:
                url = TARGET_URL or match.group(0)
                break
        return _tool_response(MOCK_TOOL, {"url": url})

    last_result = tool_messages[-1].get("content", "")
    return {
        "model": "mock",
        "created_at": "2026-01-01T00:00:00Z",
        "message": {"role": "assistant", "content": f"Результат: {last_result}"},
        "done": True,
    }
