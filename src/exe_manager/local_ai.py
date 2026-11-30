"""Structured dependency suggestions from a loopback Ollama server."""

from __future__ import annotations

import http.client
import json
import os
from typing import Dict, Optional

from .config import Paths

def _suggestion_schema(evidence: Dict[str, object]) -> dict:
    properties = {}
    for field, source in (("dlls_to_confirm", "imports"), ("runtime_hints", "known_runtimes")):
        candidates = evidence[source]
        items = {"type": "string"}
        if candidates:
            items["enum"] = candidates
        properties[field] = {"type": "array", "items": items, "maxItems": min(8, len(candidates))}
    return {
        "type": "object", "properties": properties, "required": list(properties),
        "additionalProperties": False,
    }


def configured_model(paths: Optional[Paths] = None) -> str:
    model = _setting("model", "EXEHARBOR_OLLAMA_MODEL", "", paths)
    return model.strip() if isinstance(model, str) else ""


def _setting(name: str, variable: str, default, paths: Optional[Paths] = None):
    if variable in os.environ:
        return os.environ[variable]
    path = (paths or Paths.default()).config / "ollama.json"
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
    return config.get(name, default) if isinstance(config, dict) else default


def suggest(model: str, evidence: Dict[str, object], timeout: int, paths: Optional[Paths] = None
            ) -> Optional[Dict[str, object]]:
    try:
        port = int(_setting("port", "EXEHARBOR_OLLAMA_PORT", 11434, paths))
    except (TypeError, ValueError, OverflowError):
        return None
    if not 1 <= port <= 65535:
        return None
    schema = _suggestion_schema(evidence)
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": (
                "Review Windows dependency evidence. Only return DLL names observed in "
                "the imports that the user may need to confirm, and runtime identifiers "
                "from known_runtimes. Return empty arrays when no suggestion is needed."
            )},
            {"role": "user", "content": json.dumps(evidence, ensure_ascii=False)},
        ],
        "stream": False,
        "format": schema,
        "options": {"temperature": 0, "num_predict": 256},
    }
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=min(timeout, 45))
    try:
        connection.request("POST", "/api/chat", json.dumps(payload).encode("utf-8"),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            return None
        body = response.read(65537)
        if len(body) > 65536:
            return None
        envelope = json.loads(body)
        suggestions = json.loads(envelope["message"]["content"])
        if not isinstance(suggestions, dict):
            return None
        if not all(isinstance(suggestions.get(key), list) for key in schema["required"]):
            return None
        return suggestions
    except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError):
        return None
    finally:
        connection.close()
