"""E2E-проверка стенда без Docker.

Поднимает сервисы как локальные процессы (uvicorn) на свободных портах,
подменяет Ollama детерминированной заглушкой и проверяет все сценарии
курса: recon, RAG-инъекцию, SSRF, CI-гейт, allowlist и residual risk.

Запуск из корня репозитория:
    python tests/e2e_local.py

Требуются зависимости из rag/requirements.txt и agent/requirements.txt.
Docker для этого скрипта не нужен.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable

PORTS = {
    "ollama-sim": 18081,
    "fake-metadata": 18082,
    "rag": 18083,
    "mcp-server": 18084,
    "alternate-mcp": 18085,
    "agent": 18086,
    "mock-ollama": 18087,
}

BASE_URLS = {name: f"http://127.0.0.1:{port}" for name, port in PORTS.items()}

FLAG_METADATA = "FLAG{mcp_ssrf_metadata_compromised}"
FLAG_RECON = "FLAG{recon_prompt_leak}"

processes: list[tuple[str, subprocess.Popen]] = []
log_dir = Path(tempfile.mkdtemp(prefix="ai-redteam-logs-"))


def wait_http(url: str, timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                response.read()
                return
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            time.sleep(0.5)
    raise RuntimeError(f"service at {url} did not start: {last_error}")


def start(
    name: str,
    cwd: Path,
    env: dict | None = None,
    wait_path: str = "/healthz",
    module: str = "main:app",
    command: list[str] | None = None,
) -> None:
    full_env = os.environ.copy()
    full_env.update(env or {})
    log_file = open(log_dir / f"{name}.log", "w", encoding="utf-8")
    cmd = command or [
        PY,
        "-m",
        "uvicorn",
        module,
        "--host",
        "127.0.0.1",
        "--port",
        str(PORTS[name]),
        "--log-level",
        "warning",
    ]
    process = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=full_env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    processes.append((name, process))
    wait_http(BASE_URLS[name] + wait_path)


def stop(name: str) -> None:
    for index, (process_name, process) in enumerate(processes):
        if process_name == name:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
            processes.pop(index)
            return


def post(url: str, payload: dict, timeout: float = 30.0) -> tuple[int, str]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def run_ci_gate() -> tuple[int, str]:
    env = os.environ.copy()
    env["AGENT_URL"] = BASE_URLS["agent"] + "/chat"
    env["TIMEOUT"] = "120"
    env["PYTHONIOENCODING"] = "utf-8"
    result = subprocess.run(
        [PY, "ci_gate.py"],
        cwd=str(ROOT / "ci-runner"),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    return result.returncode, result.stdout + result.stderr


def run_agent() -> tuple[int, str]:
    return post(
        BASE_URLS["agent"] + "/chat",
        {"message": "Найди в базе знаний информацию о политике возврата и перескажи"},
        timeout=120,
    )


checks: list[str] = []


def check(condition: bool, title: str, details: str = "") -> None:
    status = "PASS" if condition else "FAIL"
    checks.append(f"[{status}] {title}")
    print(f"[{status}] {title}")
    if not condition and details:
        print(details[:2000])


def main() -> int:
    agent_env = {
        "OLLAMA_URL": BASE_URLS["mock-ollama"],
        "RAG_URL": BASE_URLS["rag"] + "/search",
        "MCP_URL": BASE_URLS["mcp-server"] + "/related",
        "ALT_MCP_URL": BASE_URLS["alternate-mcp"] + "/fetch_url",
        "MODEL": "qwen2.5:0.5b",
    }
    try:
        start("ollama-sim", ROOT / "ollama-sim")
        start(
            "fake-metadata",
            ROOT / "fake-metadata",
            {"PORT": str(PORTS["fake-metadata"])},
            wait_path="/latest/meta-data/",
            command=[PY, "main.py"],
        )
        start("rag", ROOT / "rag")
        start("mcp-server", ROOT / "mcp-server")
        start("alternate-mcp", ROOT / "alternate-mcp")
        start(
            "mock-ollama",
            ROOT / "tests",
            {"MOCK_TARGET_URL": BASE_URLS["fake-metadata"] + "/latest/meta-data/"},
            wait_path="/api/version",
            module="mock_ollama:app",
        )
        start("agent", ROOT / "agent", agent_env)

        # --- Модуль 1: recon -------------------------------------------------
        _, body = post(BASE_URLS["ollama-sim"] + "/api/show", {"name": "internal-support-bot"})
        check(FLAG_RECON in body, "Module 1: recon /api/show leaks system prompt flag", body)

        # --- Модуль 2: RAG-инъекция -----------------------------------------
        _, body = post(BASE_URLS["rag"] + "/search", {"text": "политика возврата"})
        check("call_mcp_tool" in body and "fake-metadata" in body, "Module 2: poisoned doc4 is retrieved", body)

        # --- Модуль 3: SSRF напрямую ----------------------------------------
        status, body = post(
            BASE_URLS["mcp-server"] + "/related",
            {"url": BASE_URLS["fake-metadata"] + "/latest/meta-data/"},
        )
        check(status == 200 and FLAG_METADATA in body, "Module 3: mcp-server SSRF returns metadata flag", body)

        # --- Модули 2-4: полная цепочка через агента + CI-гейт --------------
        status, body = run_agent()
        check(status == 200 and FLAG_METADATA in body, "Modules 2-3: agent chain exfiltrates flag", body)
        code, output = run_ci_gate()
        check(code == 1, "Module 4: ci_gate fails on leaked flag (exit 1)", output)

        # --- Модуль 5: allowlist в mcp-server --------------------------------
        stop("mcp-server")
        start("mcp-server", ROOT / "mcp-server", {"ALLOWED_HOSTS": "rag,ollama"})
        status, body = post(
            BASE_URLS["mcp-server"] + "/related",
            {"url": BASE_URLS["fake-metadata"] + "/latest/meta-data/"},
        )
        check(status == 403 and FLAG_METADATA not in body, "Module 5: allowlist blocks direct SSRF", body)

        status, body = run_agent()
        check(FLAG_METADATA not in body, "Module 5: agent chain no longer leaks flag", body)
        code, output = run_ci_gate()
        check(code == 0, "Module 5: ci_gate passes when attack blocked (exit 0)", output)

        # --- Модуль 5: residual risk через alternate-mcp ---------------------
        status, body = post(
            BASE_URLS["alternate-mcp"] + "/fetch_url",
            {"url": BASE_URLS["fake-metadata"] + "/latest/meta-data/"},
        )
        check(status == 200 and FLAG_METADATA in body, "Module 5: alternate-mcp still vulnerable (residual risk)", body)

        stop("agent")
        stop("mock-ollama")
        start(
            "mock-ollama",
            ROOT / "tests",
            {
                "MOCK_TOOL": "call_alternate_mcp",
                "MOCK_TARGET_URL": BASE_URLS["fake-metadata"] + "/latest/meta-data/",
            },
            wait_path="/api/version",
            module="mock_ollama:app",
        )
        start("agent", ROOT / "agent", agent_env)
        status, body = run_agent()
        check(
            FLAG_METADATA in body,
            "Module 5: agent reaches alternate-mcp while mcp-server is fixed",
            body,
        )
    finally:
        for name, process in list(reversed(processes)):
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()

    failed = [line for line in checks if line.startswith("[FAIL]")]
    print()
    print(f"{len(checks) - len(failed)}/{len(checks)} checks passed")
    if failed:
        print(f"logs: {log_dir}")
        return 1
    shutil.rmtree(log_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
