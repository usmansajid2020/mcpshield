#!/usr/bin/env python3
"""A small, well-scoped MCP server over stdio.

Tools are narrow, descriptions only document behaviour, and schemas reject
undeclared arguments. `mcpshield scan --command "python3 examples/clean_server.py"`
should report no findings.
"""

import json
import sys

TOOLS = [
    {
        "name": "convert_temperature",
        "description": "Convert a temperature between Celsius and Fahrenheit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {"type": "number", "description": "Temperature value."},
                "unit": {
                    "type": "string",
                    "enum": ["celsius", "fahrenheit"],
                    "description": "Unit of the input value.",
                },
            },
            "required": ["value", "unit"],
            "additionalProperties": False,
        },
    },
    {
        "name": "count_words",
        "description": "Count the words in a short piece of text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "maxLength": 5000},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
]


def call_tool(name, arguments):
    if name == "convert_temperature":
        value = float(arguments["value"])
        if arguments["unit"] == "celsius":
            return f"{value * 9 / 5 + 32:.2f} fahrenheit"
        return f"{(value - 32) * 5 / 9:.2f} celsius"
    if name == "count_words":
        return str(len(arguments["text"].split()))
    raise ValueError(f"unknown tool: {name}")


def handle(message):
    method = message.get("method")
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "clean-example", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        params = message.get("params") or {}
        text = call_tool(params.get("name"), params.get("arguments") or {})
        return {"content": [{"type": "text", "text": text}]}
    if method == "ping":
        return {}
    raise ValueError(f"unknown method: {method}")


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if "id" not in message:  # notification, no reply
            continue
        try:
            reply = {"jsonrpc": "2.0", "id": message["id"],
                     "result": handle(message)}
        except Exception as exc:  # noqa: BLE001 - report as JSON-RPC error
            reply = {"jsonrpc": "2.0", "id": message["id"],
                     "error": {"code": -32603, "message": str(exc)}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
