"""
llm_client.py - talks to the real LLM (Gemini or Groq).

The rest of the backend only uses ONE function:  get_llm_client().generate(prompt)
So switching provider never changes any other file - just edit LLM_PROVIDER in .env.
"""

import re
import time

import httpx

from backend import config


class LLMError(Exception):
    """Raised when the LLM call fails (no key, network problem, bad response...)."""


def _explain_error(provider: str, error: Exception, api_key: str) -> str:
    """
    Turn an exception into a readable message, e.g.
    "Gemini call failed: HTTP 404 - models/xyz is not found ..."
    We show the status code and the provider's own message, but NEVER the API key.
    """
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        try:
            detail = error.response.json()["error"]["message"]  # Gemini and Groq both use this shape
        except (ValueError, KeyError, TypeError):
            detail = error.response.text[:300]
        message = f"{provider} call failed: HTTP {status} - {detail}"
    elif isinstance(error, httpx.ConnectError) and provider == "Ollama":
        message = f"Ollama call failed: cannot connect to {config.OLLAMA_BASE_URL}. Is Ollama running (`ollama serve`)?"
    else:
        message = f"{provider} call failed: {type(error).__name__}: {error}"
    return message.replace(api_key, "***") if api_key else message


def _post_with_retry(url: str, retries: int = 2, **kwargs) -> httpx.Response:
    """
    POST, and try again (after 2s, then 4s) if the provider says "busy" (HTTP 429 or 503).
    These errors are usually temporary. Any other error is raised right away.
    """
    for attempt in range(retries + 1):
        response = httpx.post(url, timeout=60, **kwargs)
        if response.status_code in (429, 503) and attempt < retries:
            time.sleep(2 * (attempt + 1))
            continue
        response.raise_for_status()
        return response


# Added to the end of a reply that hit the token limit, so nobody mistakes it for a finished answer
TRUNCATION_NOTICE = "\n\n[Reply cut off: the output length limit was reached.]"


class LLMClient:
    """The small interface every provider must follow."""

    def generate(self, prompt: str) -> str:
        raise NotImplementedError


class GeminiClient(LLMClient):
    DEFAULT_MODEL = "gemini-3.5-flash-lite"

    def generate(self, prompt: str) -> str:
        if not config.GEMINI_API_KEY:
            raise LLMError("GEMINI_API_KEY is not set in .env")
        model = config.LLM_MODEL or self.DEFAULT_MODEL
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        body = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": config.LLM_MAX_TOKENS},
        }
        try:
            r = _post_with_retry(url, json=body, headers={"x-goog-api-key": config.GEMINI_API_KEY})
            candidate = r.json()["candidates"][0]
        except (httpx.HTTPError, KeyError, IndexError) as e:
            raise LLMError(_explain_error("Gemini", e, config.GEMINI_API_KEY)) from e

        # A reply can come in several parts: join all the text parts (skip the model's private "thoughts")
        parts = candidate.get("content", {}).get("parts", [])
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        finish = candidate.get("finishReason", "STOP")
        if not text:
            raise LLMError(f"Gemini returned no text (finishReason: {finish})")
        if finish == "MAX_TOKENS":
            text += TRUNCATION_NOTICE
        return text


class GroqClient(LLMClient):
    DEFAULT_MODEL = "llama-3.3-70b-versatile"

    def generate(self, prompt: str) -> str:
        if not config.GROQ_API_KEY:
            raise LLMError("GROQ_API_KEY is not set in .env")
        body = {
            "model": config.LLM_MODEL or self.DEFAULT_MODEL,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": config.LLM_MAX_TOKENS,
        }
        try:
            r = _post_with_retry(
                "https://api.groq.com/openai/v1/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {config.GROQ_API_KEY}"},
            )
            choice = r.json()["choices"][0]
            text = choice["message"]["content"]
        except (httpx.HTTPError, KeyError, IndexError) as e:
            raise LLMError(_explain_error("Groq", e, config.GROQ_API_KEY)) from e
        if choice.get("finish_reason") == "length":
            text += TRUNCATION_NOTICE
        return text


class OllamaClient(LLMClient):
    """Open-source models running locally with Ollama (https://ollama.com). No API key needed."""

    DEFAULT_MODEL = "qwen3:4b"

    def generate(self, prompt: str) -> str:
        model = config.LLM_MODEL or self.DEFAULT_MODEL
        body = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "think": False,  # qwen3 can "think" first; we only want the final answer
            "options": {"num_predict": config.LLM_MAX_TOKENS},
        }
        try:
            r = _post_with_retry(f"{config.OLLAMA_BASE_URL.rstrip('/')}/api/chat", json=body)
            data = r.json()
            text = data["message"]["content"]
        except (httpx.HTTPError, KeyError, ValueError) as e:
            raise LLMError(_explain_error("Ollama", e, "")) from e
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()  # in case the model thought anyway
        if data.get("done_reason") == "length":
            text += TRUNCATION_NOTICE
        return text


class MockClient(LLMClient):
    """
    Fake LLM for tests and demos: no internet, no API key.
    It just repeats the question and the documents/tool results it was given,
    so we can SEE exactly what reached the LLM.
    """

    def generate(self, prompt: str) -> str:
        question = prompt.split("USER QUESTION:")[-1].strip()
        context = prompt.split("DOCUMENTS:")[1].split("CONVERSATION SO FAR:")[0].strip()
        return f"[mock LLM] You asked: {question}\nContext I received: {context}"


def get_llm_client() -> LLMClient:
    """Pick the client based on LLM_PROVIDER in .env."""
    providers = {"gemini": GeminiClient, "groq": GroqClient, "ollama": OllamaClient, "mock": MockClient}
    if config.LLM_PROVIDER not in providers:
        raise LLMError(f"Unknown LLM_PROVIDER '{config.LLM_PROVIDER}'. Use: {', '.join(providers)}")
    return providers[config.LLM_PROVIDER]()
