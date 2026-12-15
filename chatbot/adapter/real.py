"""Real adapter: placeholder for the new compiler (interface v2).

Not implemented on purpose. The team is redesigning the compiler so that it takes
the whole policy document and returns the list of rules itself. When it exists,
call it here and return its response unchanged:

    {
      "interface_version": 2,
      "document_status": "ready" | "incomplete",
      "rules": [{"id": "r1", "source": "...", "result": {...}}, ...],
      "ignored": [{"text": "...", "reason": "..."}],
      "policy_findings": [{"severity": "...", "kind": "...", "rules": [...], "message": "..."}]
    }

The adapter entry point (adapter/__init__.py) checks the response against the
contract. Until then any call fails, and the entry point turns that into the
section 6.2 fallback (one rule r1 with needs_info / "rephrase").
"""

from .types import Answer, Choice, DocumentResult


def compile_document(document: str, answers: list[Answer] | None = None,
                     choices: list[Choice] | None = None) -> DocumentResult:
    raise NotImplementedError("the real compiler is not connected yet")
