"""The only module that talks to an LLM (OpenAI-compatible chat-completions API).

The compiler may request untrusted structured rule candidates. Summaries and enforcement remain deterministic.

LLM_MODE=mock -> fixed messages, no key, no network.
LLM_MODE=real -> calls {LLM_BASE_URL}/chat/completions. Any failure falls back to
the fixed message, and errors never include the key or the response body.
"""

import json
import time
import threading
import urllib.error
import urllib.request

from config import Settings

TIMEOUT_SECONDS = 20
MIN_TIMEOUT_SECONDS = 0.1
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = 0.5
MAX_RETRY_AFTER_SECONDS = 5
COOLDOWN_SECONDS = 30
MAX_REPLY_CHARS = 600
MAX_API_REPLY_BYTES = 256 * 1024

EVENTS = ("greeting", "ready", "incomplete", "confirmed")

FIXED_MESSAGES = {
    "greeting": (
        "Paste your policy below, or load a .md or .txt file. I will list every "
        "rule I find and ask about anything that is unclear."
    ),
    "ready": "Every rule is clear. Review the cards, then confirm all.",
    "incomplete": "Some rules need your input. Please check the highlighted cards.",
    "confirmed": "The policy is confirmed. You can export it as JSON.",
}

SYSTEM_PROMPT = (
    "You write one short, friendly sentence for a policy-authoring tool used by a "
    "compliance officer. You only phrase a status line for the given event. "
    "Never state, invent or change rule details, tools, numbers or interpretations: the "
    "interface shows those separately. Plain text only, no markdown."
)

EVENT_HINTS = {
    "greeting": "Invite the author to paste a policy or load a .md or .txt file.",
    "ready": "Every rule was understood. Ask the author to review the cards and confirm all.",
    "incomplete": "Some rules need the author's input. Ask them to check the highlighted cards.",
    "confirmed": "The policy was confirmed. Mention that it can be exported as JSON.",
}


class LLMError(Exception):
    """Raised internally; message never contains secrets or response bodies."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would resend the Authorization header to a redirect target: refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _is_retryable(exc) -> bool:
    """A 4xx other than 429 is a contract error and is never retried."""
    return not (
        isinstance(exc, urllib.error.HTTPError) and 400 <= exc.code < 500 and exc.code != 429
    )


def _retry_delay(exc, attempt_number: int) -> float:
    """Exponential backoff; a 429 may ask for longer, up to a bound."""
    delay = BACKOFF_SECONDS * (2**attempt_number)
    if isinstance(exc, urllib.error.HTTPError) and exc.code == 429:
        retry_after = (exc.headers or {}).get("Retry-After", "")
        if str(retry_after).isdigit():
            delay = max(delay, min(MAX_RETRY_AFTER_SECONDS, int(retry_after)))
    return delay


def _call_failed(exc) -> LLMError:
    """Name the failure type and HTTP status only, never a key or response body."""
    detail = str(getattr(exc, "code", "")) if isinstance(exc, urllib.error.HTTPError) else ""
    return LLMError(f"LLM call failed ({type(exc).__name__}{' ' + detail if detail else ''})")


class LLM:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._lock = threading.Lock()
        self._retry_at = 0.0
        self._status = "not_checked" if settings.llm_mode == "real" else "offline"
        self.last_usage = None  # token accounting from the last successful call

    @property
    def mode(self) -> str:
        return self._settings.llm_mode

    @property
    def availability(self):
        return self._status

    def message(self, event: str) -> str:
        """Return the status line for an event. Never raises."""
        if event not in EVENTS:
            event = "incomplete"  # never claim more than we know
        fallback = FIXED_MESSAGES[event]
        if self._settings.llm_mode != "real":
            return fallback
        try:
            payload = {"event": event, "instruction": EVENT_HINTS[event]}
            reply = self.chat(
                [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(payload)},
                ]
            )
            reply = " ".join(reply.split())[:MAX_REPLY_CHARS]
            return reply or fallback
        except Exception:
            return fallback

    def chat(
        self, messages: list[dict], *, max_tokens: int = 200, timeout: float = TIMEOUT_SECONDS
    ) -> str:
        """One chat-completions call. Raises LLMError without leaking details."""
        s = self._settings
        with self._lock:
            if s.llm_mode != "real" or time.monotonic() < self._retry_at:
                raise LLMError("LLM offline or in cooldown")
        body = json.dumps(
            {
                "model": s.llm_model,
                "messages": messages,
                "temperature": s.llm_temperature,
                "max_tokens": max_tokens,
            }
        ).encode("utf-8")
        for number in range(MAX_ATTEMPTS):
            try:
                content = self._request(body, timeout)
                break
            except Exception as exc:
                if number == MAX_ATTEMPTS - 1 or not _is_retryable(exc):
                    with self._lock:
                        self._status = "unavailable"
                        self._retry_at = time.monotonic() + COOLDOWN_SECONDS
                    raise _call_failed(exc) from None
                time.sleep(_retry_delay(exc, number))
        with self._lock:
            self._status = "available"
            self._retry_at = 0.0
        return content

    def _request(self, body: bytes, timeout: float) -> str:
        """A single HTTP attempt: the reply text, recording token usage."""
        s = self._settings
        request = urllib.request.Request(
            s.llm_base_url + "/chat/completions",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + s.llm_api_key,
            },
        )
        socket_timeout = max(MIN_TIMEOUT_SECONDS, min(timeout, TIMEOUT_SECONDS))
        with _OPENER.open(request, timeout=socket_timeout) as response:
            raw = response.read(MAX_API_REPLY_BYTES + 1)
            if len(raw) > MAX_API_REPLY_BYTES:
                raise ValueError("LLM response too large")
            data = json.loads(raw.decode("utf-8"))
        content = data["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("LLM response has no text content")
        usage = data.get("usage") if isinstance(data, dict) else None
        if isinstance(usage, dict):
            with self._lock:
                self.last_usage = {
                    k: usage[k]
                    for k in ("prompt_tokens", "completion_tokens", "total_tokens")
                    if type(usage.get(k)) is int
                }
        return content
