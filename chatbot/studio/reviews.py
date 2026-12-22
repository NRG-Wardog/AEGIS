"""Single-use review tokens that bind a confirmation to what the author was shown."""

import secrets
import time
from typing import NamedTuple

from .web import BadRequest

REVIEW_TTL_SECONDS = 1800
MAX_PENDING_REVIEWS = 64


class Review(NamedTuple):
    expires: float  # time.monotonic() deadline
    document: str
    result: dict
    scenarios: list
    baseline: int
    registry: dict | None
    deployment: dict | None  # the candidate manifest in dynamic mode
    catalog_gates: dict | None
    author: str


def store_review(server, **reviewed) -> str:
    """Remember a compiled policy (every Review field except expires); return its token."""
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with server.review_lock:
        server.reviews = {k: v for k, v in server.reviews.items() if v.expires > now}
        if len(server.reviews) >= MAX_PENDING_REVIEWS:
            server.reviews.pop(next(iter(server.reviews)))
        server.reviews[token] = Review(expires=now + REVIEW_TTL_SECONDS, **reviewed)
    return token


def consume_review(server, body) -> Review:
    """Take the review named by the request once its acknowledgements and expectations hold."""
    token = body.get("review_token")
    if server.settings.compiler_mode != "real" or not isinstance(token, str):
        raise BadRequest(409, "no real policy to activate")
    from policy_scenarios import check_expectations

    with server.review_lock:
        review = server.reviews.get(token)
        if review is None or review.expires < time.monotonic():
            raise BadRequest(409, "review expired; compile the policy again")
        if review.result["ignored"] and body.get("acknowledged_ignored") is not True:
            raise BadRequest(400, "Review and explicitly acknowledge all non-rule text.")
        try:
            mismatches = check_expectations(review.scenarios, body.get("expectations"))
        except ValueError as exc:
            raise BadRequest(400, str(exc)) from None
        if mismatches:
            raise BadRequest(
                409,
                "Scenario expectations disagree with the compiled policy. Revise the rules.",
            )
        server.reviews.pop(token)
    return review
