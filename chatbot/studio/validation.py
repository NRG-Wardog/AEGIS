"""Shape and size checks of the /api/compile body."""

from aegis_limits import MAX_DOCUMENT_CHARS, MAX_RULES

from .web import BadRequest

MAX_ANSWERS = MAX_RULES * 4
MAX_CHOICES = MAX_RULES
MAX_VALUE_CHARS = 500
MAX_ID_CHARS = 64


def check_document(body: dict) -> str:
    document = body.get("document")
    if not isinstance(document, str) or not document.strip():
        raise BadRequest(400, "'document' must be a non-empty string")
    if len(document) > MAX_DOCUMENT_CHARS:
        raise BadRequest(400, f"'document' is longer than {MAX_DOCUMENT_CHARS} characters")
    return document


def _record_list(body: dict, name: str, max_items: int, limits: dict, shape: str) -> list[dict]:
    """body[name] as a bounded list of objects with exactly the given short string fields."""
    items = body.get(name, [])
    if not isinstance(items, list) or len(items) > max_items:
        raise BadRequest(400, f"'{name}' must be a list of at most {max_items} items")
    for item in items:
        if not (
            isinstance(item, dict)
            and set(item) == set(limits)
            and all(isinstance(item[k], str) and len(item[k]) <= n for k, n in limits.items())
        ):
            raise BadRequest(400, shape)
    return items


def check_answers(body: dict) -> list[dict]:
    return _record_list(
        body,
        "answers",
        MAX_ANSWERS,
        {"rule_id": MAX_ID_CHARS, "id": MAX_ID_CHARS, "value": MAX_VALUE_CHARS},
        'each answer must be {"rule_id": str, "id": str, "value": str}',
    )


def check_choices(body: dict) -> list[dict]:
    return _record_list(
        body,
        "choices",
        MAX_CHOICES,
        {"rule_id": MAX_ID_CHARS, "option_id": MAX_ID_CHARS},
        'each choice must be {"rule_id": str, "option_id": str}',
    )
