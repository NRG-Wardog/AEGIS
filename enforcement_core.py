"""Transport-independent admission. Caller holds a stable policy snapshot."""

from contextlib import nullcontext
from generic_policy import decide, validate_values
from operations import Operations


def authorize(
    registry, rules, version, subject, action, args, authority, audit, event, *, context=None
):
    validate_values(registry["tools"][action]["args"], args)
    fields = registry["context"]
    reservation = (
        authority.admission(subject, version, action, args)
        if isinstance(authority, Operations)
        or getattr(authority, "supports_atomic_admission", False)
        else nullcontext(({"paused": False}, None, None, None))
    )
    with reservation as (control, ticket, consume, enqueue):
        ctx = dict(context() if callable(context) else context or {})
        if "subject" in fields:
            ctx["subject"] = subject
        if "request_approved" in fields:
            ctx["request_approved"] = ticket is not None
        allowed, reason = decide(registry, rules, action, args, ctx)
        pending = None
        if control["paused"]:
            allowed, reason = False, "gateway_paused"
        elif not allowed and enqueue is not None and "request_approved" in fields and not ticket:
            if decide(registry, rules, action, args, {**ctx, "request_approved": True})[0]:
                pending = enqueue(ctx)
                reason = "human_approval_required"
        if allowed and ticket is not None and "request_approved" in fields:
            consume()
        if audit is not None:
            from trusted_context import temporal_facts_for

            audit.record(
                event,
                version,
                action,
                args,
                "ALLOW" if allowed else "DENY",
                reason,
                subject=subject,
                approval=ticket if allowed else None,
                facts=temporal_facts_for(fields, args),
            )
    return allowed, reason, pending
