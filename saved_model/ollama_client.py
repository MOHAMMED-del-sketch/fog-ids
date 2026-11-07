import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from fastapi import HTTPException


# 127.0.0.1 مو localhost: ويندوز يجرب IPv6 اول ويضيع ثانيتين بكل طلب
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
# urlopen يقبل file:// كمان: لو أحد غيّر المتغير لـ file:///etc/passwd ينقرأ ملف محلي. نقبل http/https بس
if not OLLAMA_BASE_URL.startswith(("http://", "https://")):
    raise ValueError("OLLAMA_BASE_URL must start with http:// or https://")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
OLLAMA_EMBED_MODEL = os.getenv("OLLAMA_EMBED_MODEL", "bge-m3")


def embed(texts: list[str]) -> list[list[float]]:
    """يحوّل النصوص لمتجهات تمثل معناها. يرمي استثناء لو Ollama او الموديل غير متوفر."""
    request = Request(
        f"{OLLAMA_BASE_URL}/api/embed",
        data=json.dumps({"model": OLLAMA_EMBED_MODEL, "input": texts}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=120) as response:  # nosec B310 - المخطط محصور بـ http/https فوق
        return json.loads(response.read().decode("utf-8"))["embeddings"]


def ask_ollama(messages: list[dict[str, str]], options: dict | None = None) -> str:
    body = {"model": OLLAMA_MODEL, "messages": messages, "stream": False}
    if options:
        body["options"] = options  # مثلاً {"temperature": 0} للحَكَم: نفس الجواب كل مرة
    request = Request(
        f"{OLLAMA_BASE_URL}/api/chat",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=120) as response:  # nosec B310 - المخطط محصور بـ http/https فوق
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise HTTPException(status_code=502, detail=f"Ollama returned HTTP {error.code}.") from error
    except (URLError, TimeoutError) as error:
        raise HTTPException(
            status_code=503,
            detail="Ollama is unavailable. Start Ollama and check OLLAMA_BASE_URL.",
        ) from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HTTPException(status_code=502, detail="Ollama returned an invalid response.") from error

    message = result.get("message", {})
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        raise HTTPException(status_code=502, detail="Ollama response did not contain message content.")
    return content