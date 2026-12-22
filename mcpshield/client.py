"""Minimal MCP client over stdio.

Speaks just enough JSON-RPC to run the MCP handshake (``initialize`` followed
by ``notifications/initialized``) and fetch ``tools/list``. It never calls a
tool: scanning a server should not trigger the behaviour being scanned.
"""

from __future__ import annotations

import json
import select
import shlex
import subprocess
import sys
from typing import Any

from . import __version__

PROTOCOL_VERSION = "2024-11-05"


class MCPClientError(RuntimeError):
    pass


class StdioMCPClient:
    def __init__(self, command: list[str], timeout: float = 10.0):
        if not command:
            raise ValueError("command must not be empty")
        self.command = command
        self.timeout = timeout
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1

    def __enter__(self) -> "StdioMCPClient":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def start(self) -> None:
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise MCPClientError(
                f"could not start server command {self.command!r}: {exc}"
            ) from exc

    def close(self) -> None:
        if self._proc is None:
            return
        proc, self._proc = self._proc, None
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait()

    def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        try:
            self._proc.stdin.write(json.dumps(payload) + "\n")
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise MCPClientError(
                f"server closed its input stream: {exc}{self._stderr_tail()}"
            ) from exc

    def _stderr_tail(self) -> str:
        proc = self._proc
        if proc is None or proc.poll() is None or proc.stderr is None:
            return ""
        try:
            tail = proc.stderr.read().strip().splitlines()[-3:]
        except OSError:
            return ""
        return f" (server stderr: {' | '.join(tail)})" if tail else ""

    def _read_message(self) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdout is not None
        stdout = self._proc.stdout
        if select.select([stdout], [], [], self.timeout)[0]:
            line = stdout.readline()
        else:
            raise MCPClientError(
                f"timed out after {self.timeout}s waiting for the server"
                f"{self._stderr_tail()}"
            )
        if not line:
            raise MCPClientError(
                f"server closed its output stream{self._stderr_tail()}"
            )
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            raise MCPClientError(
                f"server sent a non-JSON line: {line.strip()[:200]!r}"
            ) from exc
        if not isinstance(message, dict):
            raise MCPClientError(f"server sent a non-object message: {message!r}")
        return message

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        request_id = self._next_id
        self._next_id += 1
        self._send({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        })
        # Skip server-initiated notifications/requests until our reply arrives.
        while True:
            message = self._read_message()
            if message.get("id") != request_id:
                continue
            if "error" in message:
                error = message["error"]
                detail = error.get("message", error) if isinstance(error, dict) else error
                raise MCPClientError(f"{method} failed: {detail}")
            result = message.get("result")
            if not isinstance(result, dict):
                raise MCPClientError(f"{method} returned no result object")
            return result

    def list_tools(self) -> list[dict[str, Any]]:
        """Run the handshake and return the server's tool definitions."""
        if self._proc is None:
            self.start()
        self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcpshield", "version": __version__},
        })
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        result = self._request("tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise MCPClientError("tools/list result has no 'tools' list")
        return tools


def fetch_tools(command: str, timeout: float = 10.0) -> list[dict[str, Any]]:
    """Fetch tools/list from a server started with a shell-style command."""
    argv = shlex.split(command, posix=sys.platform != "win32")
    with StdioMCPClient(argv, timeout=timeout) as client:
        return client.list_tools()
