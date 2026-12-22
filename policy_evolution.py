"""Semantic catalog evolution: fingerprints, diffs, compatibility and reuse.

Pure functions over validated deployment manifests and normalized registries
(``generic_policy.load_registry``). Nothing here activates a policy: every
decision is advisory input for a caller that must still fail closed.

Field paths use the runtime notation: ``arg.<name>``/``ctx.<name>``, ``[]`` for
collection items, and the symbolic suffixes ``.__present``, ``.__null``,
``.__count`` and ``.__variant``.
"""

from action_registry import canonical, sha
from generic_policy import load_registry, need, validate_rule
from schema_tree import OPTIONAL

COMPATIBLE = "compatible"
REVIEW = "requires_review"
BREAKING = "breaking"

_LEVEL_RANK = {COMPATIBLE: 0, REVIEW: 1, BREAKING: 2}

_MISSING = object()


def _worst(levels):
    result = COMPATIBLE
    for level in levels:
        if _LEVEL_RANK[level] > _LEVEL_RANK[result]:
            result = level
    return result


# ---------------------------------------------------------------------------
# Canonical fingerprints over normalized schemas
# ---------------------------------------------------------------------------


def _semantic(value):
    """Canonical form where order-insensitive collections are sorted.

    ``enum`` is membership, so its order carries no meaning. Everything else,
    including composition branch order, is preserved.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key == "enum" and isinstance(item, list):
                out[key] = sorted((_semantic(x) for x in item), key=canonical)
            else:
                out[key] = _semantic(item)
        return out
    if isinstance(value, list):
        return [_semantic(x) for x in value]
    return value


def schema_fingerprint(schema):
    """Stable hash of one normalized schema subtree."""
    return sha(_semantic(schema))


def action_fingerprint(registry, action):
    need(action in registry["tools"], "unknown action")
    return schema_fingerprint(registry["tools"][action]["args"])


def action_fingerprints(registry):
    return {action: action_fingerprint(registry, action) for action in sorted(registry["tools"])}


def context_fingerprint(registry):
    return schema_fingerprint(registry["context"])


def _boolean_schema():
    return {"type": "boolean"}


def _variant_schema(branches):
    return {"type": "integer", "minimum": 0, "maximum": max(0, len(branches) - 1)}


def _count_schema(node, lower_key, upper_key):
    return {"type": "integer", "minimum": node.get(lower_key, 0), "maximum": node.get(upper_key, 0)}


def _is_map(node):
    return node.get("type") == "object" and isinstance(node.get("additionalProperties"), dict)


def _map_key_schema(node):
    return node.get("propertyNames", {"type": "string"})


def _map_entry_schema(node):
    return {
        "type": "object",
        "properties": {"key": _map_key_schema(node), "value": node["additionalProperties"]},
        "required": ["key", "value"],
        "additionalProperties": False,
    }


def _fingerprint_map(node, path, out):
    out[path + ".__count"] = schema_fingerprint(
        _count_schema(node, "minProperties", "maxProperties")
    )
    key = _map_key_schema(node)
    value = node["additionalProperties"]
    out[path + "[]"] = schema_fingerprint(_map_entry_schema(node))
    out[path + "[].key"] = schema_fingerprint(key)
    out[path + "[].value"] = schema_fingerprint(value)
    _fingerprint_node(key, path + ".key", out)
    _fingerprint_node(value, path + "[].value", out)


def _fingerprint_node(node, path, out):
    out[path] = schema_fingerprint(node)
    if node.get(OPTIONAL):
        out[path + ".__present"] = schema_fingerprint(_boolean_schema())
    if node.get("nullable"):
        out[path + ".__null"] = schema_fingerprint(_boolean_schema())
    if "oneOf" in node:
        branches = node["oneOf"]
        out[path + ".__variant"] = schema_fingerprint(_variant_schema(branches))
        for branch in branches:
            _fingerprint_node(branch, path + ".as_" + branch["type"], out)
    kind = node.get("type")
    if kind == "object" and isinstance(node.get("properties"), dict):
        for name, child in sorted(node["properties"].items()):
            _fingerprint_node(child, path + "." + name, out)
    elif _is_map(node):
        _fingerprint_map(node, path, out)
    elif kind == "array":
        out[path + ".__count"] = schema_fingerprint(_count_schema(node, "minItems", "maxItems"))
        _fingerprint_node(node["items"], path + "[]", out)


def subtree_fingerprints(fields, prefix="arg"):
    """Map every logical subtree path to its canonical hash.

    ``fields`` is a normalized field map as returned by ``schema_tree.fields``
    (registry action arguments or the signed context schema).
    """
    root = {"type": "object", "properties": fields, "additionalProperties": False}
    out = {prefix: schema_fingerprint(root)}
    for name, child in sorted(fields.items()):
        _fingerprint_node(child, prefix + "." + name, out)
    return out


def _item(node):
    if node.get("type") == "array":
        return node["items"]
    if _is_map(node):
        return _map_entry_schema(node)
    return _MISSING


def _count_of(node):
    if node.get("type") == "array":
        return _count_schema(node, "minItems", "maxItems")
    if _is_map(node):
        return _count_schema(node, "minProperties", "maxProperties")
    return _MISSING


def _union_branch(node, segment):
    for branch in node["oneOf"]:
        if "as_" + branch["type"] == segment:
            return branch
    return _MISSING


def _child(node, segment):
    if node.get("type") == "object" and isinstance(node.get("properties"), dict):
        return node["properties"].get(segment, _MISSING)
    if _is_map(node):
        if segment == "key":
            return _map_key_schema(node)
        if segment == "value":
            return node["additionalProperties"]
        return _item(node)
    if segment.isdigit():
        return _item(node)
    return _MISSING


def _step(node, segment):
    """Follow one path segment, including the symbolic ``.__*`` suffixes."""
    if node is _MISSING:
        return _MISSING
    if segment.endswith("[]"):
        return _item(_step(node, segment[:-2]))
    if segment in ("__present", "__null"):
        return _boolean_schema()
    if segment == "__variant":
        return _variant_schema(node.get("oneOf") or [])
    if segment == "__count":
        return _count_of(node)
    if segment.startswith("as_") and "oneOf" in node:
        return _union_branch(node, segment)
    return _child(node, segment)


def resolve_schema_node(fields, path):
    """Resolve a runtime field path against a normalized field map.

    Returns the normalized subtree, or a private sentinel when the path does
    not exist in this schema.
    """
    parts = path.split(".")
    need(parts and parts[0] in ("arg", "ctx"), "unsupported field path")
    node = {"type": "object", "properties": fields, "additionalProperties": False}
    for segment in parts[1:]:
        node = _step(node, segment)
        if node is _MISSING:
            return _MISSING
    return node


def path_fingerprint(fields, path):
    node = resolve_schema_node(fields, path)
    return None if node is _MISSING else schema_fingerprint(node)


def _template_path(path):
    # Property names cannot be all digits (generic_policy.FIELD), so a numeric
    # segment is always a collection index.
    return ".".join("[]" if part.isdigit() else part for part in path.split("."))


def _path_tokens(path):
    return [part[:-2] if part.endswith("[]") else part for part in _template_path(path).split(".")]


def _path_change_level(path, changes):
    tokens = _path_tokens(path)
    levels = []
    for change in changes:
        if change.get("path") is None:
            continue
        other = _path_tokens(change["path"])
        shared = min(len(tokens), len(other))
        if tokens[:shared] == other[:shared]:
            levels.append(change["level"])
    return _worst(levels) if levels else None


# ---------------------------------------------------------------------------
# Semantic diff
# ---------------------------------------------------------------------------

_KIND_LEVEL = {
    "description_only": COMPATIBLE,
    "action_added": REVIEW,
    "action_removed": COMPATIBLE,
    "action_renamed": REVIEW,
    "field_added_optional": REVIEW,
    "field_added_required": REVIEW,
    "field_removed": COMPATIBLE,
    "field_became_optional": REVIEW,
    "field_became_required": COMPATIBLE,
    "became_nullable": REVIEW,
    "became_non_nullable": COMPATIBLE,
    "type_widened": REVIEW,
    "type_narrowed": COMPATIBLE,
    "type_changed": BREAKING,
    "enum_widened": REVIEW,
    "enum_narrowed": COMPATIBLE,
    "enum_changed": REVIEW,
    "numeric_bound_widened": REVIEW,
    "numeric_bound_narrowed": COMPATIBLE,
    "numeric_bound_changed": REVIEW,
    "length_bound_widened": REVIEW,
    "length_bound_narrowed": COMPATIBLE,
    "min_items_increased": COMPATIBLE,
    "min_items_decreased": REVIEW,
    "max_items_increased": REVIEW,
    "max_items_decreased": COMPATIBLE,
    "min_properties_increased": COMPATIBLE,
    "min_properties_decreased": REVIEW,
    "max_properties_increased": REVIEW,
    "max_properties_decreased": COMPATIBLE,
    "schema_widened": REVIEW,
    "schema_narrowed": COMPATIBLE,
    "union_changed": REVIEW,
    "composition_changed": REVIEW,
    "schema_changed": REVIEW,
    "object_shape_changed": BREAKING,
    "target_changed": BREAKING,
    "target_identity_changed": BREAKING,
    "binding_kind_changed": BREAKING,
    "operation_changed": BREAKING,
    "route_changed": BREAKING,
    "ingress_changed": BREAKING,
    "http_contract_binding_changed": BREAKING,
    "http_contract_changed": REVIEW,
}

_BINDING_KINDS = {
    "target_changed",
    "target_identity_changed",
    "binding_kind_changed",
    "operation_changed",
    "route_changed",
    "ingress_changed",
    "http_contract_binding_changed",
    "http_contract_changed",
}


def _change(path, kind, old=None, new=None, message=None):
    return {
        "path": path,
        "kind": kind,
        "level": _KIND_LEVEL[kind],
        "old": old,
        "new": new,
        "message": message or kind.replace("_", " "),
    }


def _summary(node):
    if node is None or node is _MISSING:
        return None
    return {
        "type": node.get("type"),
        "optional": bool(node.get(OPTIONAL)),
        "fingerprint": schema_fingerprint(node),
    }


def _diff_fields(old, new, prefix, out):
    for name in sorted(set(old) | set(new)):
        path = prefix + "." + name
        if name not in new:
            out.append(_change(path, "field_removed", old=_summary(old[name])))
        elif name not in old:
            kind = "field_added_optional" if new[name].get(OPTIONAL) else "field_added_required"
            out.append(_change(path, kind, new=_summary(new[name])))
        else:
            _diff_node(old[name], new[name], path, out)


def _composition_change(path, key, old, new, union):
    old_hashes = sorted(schema_fingerprint(x) for x in old)
    new_hashes = sorted(schema_fingerprint(x) for x in new)
    if old_hashes == new_hashes:
        return None
    old_set, new_set = set(old_hashes), set(new_hashes)
    if union:
        kind = "union_changed"
    elif key == "oneOf":
        kind = "composition_changed"
    elif key == "anyOf":
        kind = (
            "schema_widened"
            if old_set < new_set
            else "schema_narrowed"
            if new_set < old_set
            else "composition_changed"
        )
    else:  # allOf
        kind = (
            "schema_narrowed"
            if old_set < new_set
            else "schema_widened"
            if new_set < old_set
            else "composition_changed"
        )
    return _change(path, kind, old=old_hashes, new=new_hashes)


def _enum_change(path, old, new, out):
    if "enum" not in old and "enum" not in new:
        return
    if "enum" not in old:
        out.append(_change(path, "enum_narrowed", old=None, new=new["enum"]))
        return
    if "enum" not in new:
        out.append(_change(path, "enum_widened", old=old["enum"], new=None))
        return
    a = {canonical(x) for x in old["enum"]}
    b = {canonical(x) for x in new["enum"]}
    if a == b:
        return
    if a < b:
        kind = "enum_widened"
    elif b < a:
        kind = "enum_narrowed"
    else:
        kind = "enum_changed"
    out.append(_change(path, kind, old=old["enum"], new=new["enum"]))


def _interval(schema):
    low = high = None
    low_exclusive = high_exclusive = False
    if "exclusiveMinimum" in schema:
        low, low_exclusive = schema["exclusiveMinimum"], True
    if "minimum" in schema:
        value = schema["minimum"]
        if low is None or value > low or (value == low and not low_exclusive):
            low, low_exclusive = value, False
    if "exclusiveMaximum" in schema:
        high, high_exclusive = schema["exclusiveMaximum"], True
    if "maximum" in schema:
        value = schema["maximum"]
        if high is None or value < high or (value == high and not high_exclusive):
            high, high_exclusive = value, False
    return low, low_exclusive, high, high_exclusive


def _bound_direction(old, old_exclusive, new, new_exclusive, lower):
    if old is None and new is None:
        return None
    if old is None:
        return "narrowed"
    if new is None:
        return "widened"
    if old == new:
        if old_exclusive == new_exclusive:
            return None
        return "widened" if old_exclusive and not new_exclusive else "narrowed"
    if lower:
        return "narrowed" if new > old else "widened"
    return "widened" if new > old else "narrowed"


def _diff_bounds(old, new, path, out):
    before = _interval(old)
    after = _interval(new)
    if before == after:
        return
    directions = [
        _bound_direction(before[0], before[1], after[0], after[1], True),
        _bound_direction(before[2], before[3], after[2], after[3], False),
    ]
    widened = "widened" in directions
    narrowed = "narrowed" in directions
    kind = (
        "numeric_bound_changed"
        if widened and narrowed
        else "numeric_bound_widened"
        if widened
        else "numeric_bound_narrowed"
    )
    out.append(_change(path, kind, old=before, new=after))


def _diff_lengths(old, new, path, out):
    for key, lower in (("minLength", True), ("maxLength", False)):
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        direction = _bound_direction(a, False, b, False, lower)
        kind = "length_bound_widened" if direction == "widened" else "length_bound_narrowed"
        out.append(_change(path, kind, old=a, new=b))


def _limit_change(path, family, old, new):
    if old == new:
        return None
    kind = family + "_increased" if new > old else family + "_decreased"
    return _change(path, kind, old=old, new=new)


def _diff_limits(old, new, path, out, families):
    for family, key in families:
        change = _limit_change(path, family, old.get(key, 0), new.get(key, 0))
        if change is not None:
            out.append(change)


def _diff_array(old, new, path, out):
    _diff_limits(old, new, path, out, (("min_items", "minItems"), ("max_items", "maxItems")))
    if "items" in old and "items" in new:
        _diff_node(old["items"], new["items"], path + "[]", out)


def _diff_map(old, new, path, out):
    if not (
        isinstance(old.get("additionalProperties"), dict)
        and isinstance(new.get("additionalProperties"), dict)
    ):
        out.append(_change(path, "object_shape_changed", old=_summary(old), new=_summary(new)))
        return
    families = (("min_properties", "minProperties"), ("max_properties", "maxProperties"))
    _diff_limits(old, new, path, out, families)
    _diff_node(_map_key_schema(old), _map_key_schema(new), path + ".key", out)
    _diff_node(old["additionalProperties"], new["additionalProperties"], path + "[]", out)


def _diff_scalar(old, new, path, out):
    _enum_change(path, old, new, out)
    _diff_bounds(old, new, path, out)
    _diff_lengths(old, new, path, out)


def _diff_flag(old, new, key, path, out, set_kind, cleared_kind):
    """Pop a boolean schema marker from both copies and record a flip."""
    old_flag = old.pop(key, False)
    new_flag = new.pop(key, False)
    if old_flag != new_flag:
        kind = set_kind if new_flag else cleared_kind
        out.append(_change(path, kind, old=old_flag, new=new_flag))


def _diff_compositions(old, new, path, out):
    union = "type" not in old and "type" not in new
    for key in ("allOf", "anyOf", "oneOf"):
        old_branches = old.pop(key, [])
        new_branches = new.pop(key, [])
        if old_branches == new_branches:
            continue
        change = _composition_change(path, key, old_branches, new_branches, union)
        if change is not None:
            out.append(change)


def _diff_type(old_type, new_type, path, out):
    """Record a type change; False when nothing further is comparable."""
    if old_type == new_type:
        return True
    if {old_type, new_type} == {"integer", "number"}:
        kind = "type_widened" if new_type == "number" else "type_narrowed"
        out.append(_change(path, kind, old=old_type, new=new_type))
        return True
    out.append(_change(path, "type_changed", old=old_type, new=new_type))
    return False


def _diff_body(old, new, path, out):
    kind = old.get("type")
    if kind in ("boolean", "integer", "number", "string", "null"):
        _diff_scalar(old, new, path, out)
    elif kind == "array":
        _diff_array(old, new, path, out)
    elif kind == "object":
        if isinstance(old.get("additionalProperties"), dict) or isinstance(
            new.get("additionalProperties"), dict
        ):
            _diff_map(old, new, path, out)
        else:
            _diff_fields(old.get("properties", {}), new.get("properties", {}), path, out)


def _diff_node(old, new, path, out):
    if schema_fingerprint(old) == schema_fingerprint(new):
        return
    before = len(out)
    # Each aspect is popped once compared, so the remainder is what is unexplained.
    old = dict(old)
    new = dict(new)
    _diff_flag(old, new, OPTIONAL, path, out, "field_became_optional", "field_became_required")
    _diff_flag(old, new, "nullable", path, out, "became_nullable", "became_non_nullable")
    _diff_compositions(old, new, path, out)
    if not _diff_type(old.get("type"), new.get("type"), path, out):
        return
    _diff_body(old, new, path, out)
    if len(out) == before and schema_fingerprint(old) != schema_fingerprint(new):
        out.append(
            _change(
                path, "schema_changed", old=schema_fingerprint(old), new=schema_fingerprint(new)
            )
        )


def _pair_renames(old_tools, new_tools, removed, added):
    groups = {}
    for side, tools, actions in (("old", old_tools, removed), ("new", new_tools, added)):
        for action in actions:
            fingerprint = schema_fingerprint(tools[action]["args"])
            groups.setdefault(fingerprint, {"old": [], "new": []})[side].append(action)
    pairs = []
    for fingerprint, group in sorted(groups.items()):
        olds, news = sorted(group["old"]), sorted(group["new"])
        if len(olds) == 1 and len(news) == 1:
            pairs.append({"from": olds[0], "to": news[0], "schema_fingerprint": fingerprint})
    return sorted(pairs, key=lambda item: item["from"])


def _detail_level(detail):
    if detail.get("changes"):
        return _worst(change["level"] for change in detail["changes"])
    return COMPATIBLE


def _removed_detail(old_registry, action):
    return {
        "status": "removed",
        "action": action,
        "old_action": action,
        "new_action": None,
        "schema_fingerprint_old": action_fingerprint(old_registry, action),
        "schema_fingerprint_new": None,
        "changes": [_change(None, "action_removed", old=action)],
        "fingerprints": {
            "old": subtree_fingerprints(old_registry["tools"][action]["args"]),
            "new": {},
        },
    }


def _added_detail(new_registry, action):
    return {
        "status": "added",
        "action": action,
        "old_action": None,
        "new_action": action,
        "schema_fingerprint_old": None,
        "schema_fingerprint_new": action_fingerprint(new_registry, action),
        "changes": [_change(None, "action_added", new=action)],
        "fingerprints": {
            "old": {},
            "new": subtree_fingerprints(new_registry["tools"][action]["args"]),
        },
    }


def _renamed_detail(old_registry, new_registry, source, target):
    return {
        "status": "renamed",
        "action": source,
        "old_action": source,
        "new_action": target,
        "renamed_to": target,
        "schema_fingerprint_old": action_fingerprint(old_registry, source),
        "schema_fingerprint_new": action_fingerprint(new_registry, target),
        "changes": [_change(None, "action_renamed", old=source, new=target)],
        "fingerprints": {
            "old": subtree_fingerprints(old_registry["tools"][source]["args"]),
            "new": subtree_fingerprints(new_registry["tools"][target]["args"]),
        },
    }


def _retained_detail(old_registry, new_registry, action):
    old_tool, new_tool = old_registry["tools"][action], new_registry["tools"][action]
    changes = []
    _diff_fields(old_tool["args"], new_tool["args"], "arg", changes)
    if old_tool.get("description") != new_tool.get("description"):
        changes.append(
            _change(
                None,
                "description_only",
                old=old_tool.get("description"),
                new=new_tool.get("description"),
            )
        )
    return {
        "status": "changed" if changes else "unchanged",
        "action": action,
        "old_action": action,
        "new_action": action,
        "schema_fingerprint_old": action_fingerprint(old_registry, action),
        "schema_fingerprint_new": action_fingerprint(new_registry, action),
        "changes": changes,
        "fingerprints": {
            "old": subtree_fingerprints(old_tool["args"]),
            "new": subtree_fingerprints(new_tool["args"]),
        },
    }


def _context_detail(changes, old_fingerprints, new_fingerprints):
    return {
        "changed": bool(changes),
        "changes": changes,
        "fingerprints": {"old": old_fingerprints, "new": new_fingerprints},
    }


def _actions_with_status(actions, status):
    return sorted(a for a, d in actions.items() if d["status"] == status)


def diff_registries(old_registry, new_registry):
    """Semantic diff between two normalized registries.

    ``added``/``removed`` exclude pairs recognized as renames; the ``renamed``
    list records those pairs. Every action also gets a detail entry.
    """
    old_tools, new_tools = old_registry["tools"], new_registry["tools"]
    old_names, new_names = set(old_tools), set(new_tools)
    removed = sorted(old_names - new_names)
    added = sorted(new_names - old_names)
    renames = _pair_renames(old_tools, new_tools, removed, added)
    renamed_from = {item["from"] for item in renames}
    renamed_to = {item["to"] for item in renames}
    removed = [action for action in removed if action not in renamed_from]
    added = [action for action in added if action not in renamed_to]

    actions = {action: _removed_detail(old_registry, action) for action in removed}
    actions.update((action, _added_detail(new_registry, action)) for action in added)
    for item in renames:
        source, target = item["from"], item["to"]
        actions[source] = _renamed_detail(old_registry, new_registry, source, target)
    for action in sorted(old_names & new_names):
        actions[action] = _retained_detail(old_registry, new_registry, action)

    context_changes = []
    _diff_fields(old_registry["context"], new_registry["context"], "ctx", context_changes)
    ordered = {action: actions[action] for action in sorted(actions)}
    return {
        "added": added,
        "removed": removed,
        "renamed": renames,
        "changed": _actions_with_status(ordered, "changed"),
        "unchanged": _actions_with_status(ordered, "unchanged"),
        "actions": ordered,
        "context_changed": bool(context_changes),
        "context": _context_detail(
            context_changes,
            subtree_fingerprints(old_registry["context"], "ctx"),
            subtree_fingerprints(new_registry["context"], "ctx"),
        ),
    }


_BINDING_FIELD_KINDS = {
    "target": "target_changed",
    "target_sha256": "target_identity_changed",
    "kind": "binding_kind_changed",
    "operation": "operation_changed",
    "path": "route_changed",
    "ingress": "ingress_changed",
    "ingress_prefix": "ingress_changed",
}


def _diff_binding(old, new, action):
    out = []
    for key, kind in _BINDING_FIELD_KINDS.items():
        if old.get(key) != new.get(key):
            out.append(_change(action, kind, old=old.get(key), new=new.get(key)))
    old_contract, new_contract = old.get("http_contract"), new.get("http_contract")
    if old_contract != new_contract:
        old_contract = old_contract or {}
        new_contract = new_contract or {}
        rebound = any(
            old_contract.get(k) != new_contract.get(k) for k in ("method", "path", "fields")
        )
        out.append(
            _change(
                action,
                "http_contract_binding_changed" if rebound else "http_contract_changed",
                old=schema_fingerprint(old_contract),
                new=schema_fingerprint(new_contract),
            )
        )
    return out


def _initial_diff(new_registry):
    """Diff of a first publication: every action is added."""
    added = sorted(new_registry["tools"])
    return {
        "added": added,
        "removed": [],
        "renamed": [],
        "changed": [],
        "unchanged": [],
        "actions": {action: _added_detail(new_registry, action) for action in added},
        "context_changed": False,
        "context": _context_detail([], {}, subtree_fingerprints(new_registry["context"], "ctx")),
    }


def diff_manifests(old, new):
    """Semantic diff between an old and a new validated manifest.

    ``old`` may be None for a first publication. Keys mirror
    ``diff_registries`` with binding-level changes folded into the action
    details.
    """
    need(isinstance(new, dict) and isinstance(new.get("registry"), dict), "invalid manifest")
    new_registry = load_registry(new["registry"])
    new_bindings = new.get("bindings") or {}
    need(isinstance(new_bindings, dict), "invalid bindings")
    if old is None:
        return _initial_diff(new_registry)
    need(isinstance(old, dict) and isinstance(old.get("registry"), dict), "invalid manifest")
    old_registry = load_registry(old["registry"])
    old_bindings = old.get("bindings") or {}
    need(isinstance(old_bindings, dict), "invalid bindings")
    diff = diff_registries(old_registry, new_registry)
    for action, detail in diff["actions"].items():
        if detail["status"] in ("added", "removed", "renamed"):
            continue
        binding_changes = _diff_binding(
            old_bindings.get(action, {}), new_bindings.get(action, {}), action
        )
        if binding_changes:
            detail["changes"].extend(binding_changes)
            detail["status"] = "changed"
    diff["changed"] = _actions_with_status(diff["actions"], "changed")
    diff["unchanged"] = _actions_with_status(diff["actions"], "unchanged")
    return diff


def _reason(action, kind, level, message, *, path=None, **details):
    return {
        "action": action,
        "path": path,
        "kind": kind,
        "level": level,
        **details,
        "message": message,
    }


def _status_reasons(action, detail):
    """The reason implied by an action appearing, disappearing or being renamed."""
    status = detail["status"]
    if status == "added":
        message = "new action (default deny until rules are reviewed)"
        return [_reason(action, "action_added", REVIEW, message)]
    if status == "removed":
        message = "action removed; its rules stop executing"
        return [_reason(action, "action_removed", COMPATIBLE, message)]
    if status == "renamed":
        message = "action renamed; rules must be remapped explicitly"
        renaming = {"from": action, "to": detail.get("renamed_to")}
        return [_reason(action, "action_renamed", REVIEW, message, **renaming)]
    return []


def classify(diff):
    """Compatibility contract: compatible < requires_review < breaking."""
    reasons = []
    for action in sorted(diff["actions"]):
        detail = diff["actions"][action]
        reasons.extend(_status_reasons(action, detail))
        for change in detail["changes"]:
            reasons.append({"action": action, **change})
    for change in diff["context"]["changes"]:
        reasons.append({"action": None, "scope": "context", **change})
    return {
        "level": _worst(reason["level"] for reason in reasons),
        "reasons": reasons,
        "actions": {
            "added": diff["added"],
            "removed": diff["removed"],
            "renamed": diff["renamed"],
            "changed": diff["changed"],
            "unchanged": diff["unchanged"],
        },
    }


# ---------------------------------------------------------------------------
# Rule references and affected controls
# ---------------------------------------------------------------------------


def _absolute(path, item_prefix):
    if item_prefix and (path == "item" or path.startswith("item.")):
        return item_prefix + path[4:]
    return path


def _term_paths(term, item_prefix, out):
    if not isinstance(term, dict):
        return
    if "field" in term:
        out.add(_absolute(term["field"], item_prefix))
    elif "length" in term:
        _term_paths(term["length"], item_prefix, out)
    elif "value" in term:
        return
    else:
        out.add(_absolute(next(iter(term)), item_prefix))


def _field_operator_paths(op, expression, item_prefix, out):
    """Operators that name their field directly."""
    field = _absolute(expression["field"], item_prefix)
    out.add(field)
    if op in ("all", "any", "none"):
        _condition_paths(expression["condition"], field + "[]", out)
    elif op == "has_key":
        out.add(field + ".key")
    elif op == "when_known":
        _condition_paths(expression["condition"], item_prefix, out)


def _comparison_paths(expression, item_prefix, out):
    if "left" in expression:
        _term_paths(expression["left"], item_prefix, out)
    if "right" in expression:
        _term_paths(expression["right"], item_prefix, out)
    # Literals name no field; a non-iterable "values" is still rejected.
    iter(expression.get("values", []))


def _condition_paths(expression, item_prefix, out):
    if not isinstance(expression, dict):
        return
    op = expression.get("op")
    if op in ("all", "any", "none", "exists", "present", "is_null", "has_key", "when_known"):
        _field_operator_paths(op, expression, item_prefix, out)
    elif op in ("and", "or"):
        for child in expression["args"]:
            _condition_paths(child, item_prefix, out)
    elif op == "not":
        _condition_paths(expression["arg"], item_prefix, out)
    else:
        _comparison_paths(expression, item_prefix, out)


def rule_field_paths(condition):
    """Every schema path a validated predicate can depends on.

    Quantifier item paths are expanded to their collection template, e.g.
    ``item.amount`` inside ``ALL(arg.items, ...)`` becomes
    ``arg.items[].amount``.
    """
    out = set()
    _condition_paths(condition, None, out)
    return out


def _fingerprint_index(detail, diff, side):
    """Action and context fingerprints of the ``old`` or ``new`` side."""
    index = dict(detail["fingerprints"][side])
    index.update(diff["context"]["fingerprints"][side])
    return index


def _field_reasons(rule, action, detail, diff):
    """Referenced fields whose schema (or an enclosing schema) changed."""
    old = _fingerprint_index(detail, diff, "old")
    new = _fingerprint_index(detail, diff, "new")
    all_changes = list(detail["changes"]) + list(diff["context"]["changes"])
    reasons = []
    for path in sorted(rule_field_paths(rule.get("condition", True))):
        template = _template_path(path)
        old_value, new_value = old.get(template), new.get(template)
        overlap_level = _path_change_level(path, all_changes)
        if old_value == new_value and overlap_level is None:
            continue
        if new_value is None:
            level = BREAKING
        elif overlap_level is not None:
            level = overlap_level
        else:
            level = _detail_level(detail)
        reasons.append(
            _reason(
                action,
                "referenced_field_changed",
                level,
                "rule references a field whose schema changed",
                path=path,
                old_fingerprint=old_value,
                new_fingerprint=new_value,
            )
        )
    return reasons


def rule_impact(rule, diff):
    """Reasons a rule is affected by a catalog change (empty means unaffected)."""
    action = rule.get("action") if isinstance(rule, dict) else None
    detail = diff["actions"].get(action)
    if detail is None:
        message = "rule references an unknown action"
        return [_reason(action, "unknown_action", BREAKING, message)]
    if detail["status"] == "removed":
        message = "action removed; the rule must stop executing"
        return [_reason(action, "action_removed", BREAKING, message)]
    if detail["status"] == "renamed":
        message = "action renamed; explicit rule remapping and review required"
        target = detail.get("renamed_to")
        return [_reason(action, "action_renamed", REVIEW, message, to=target)]
    reasons = _field_reasons(rule, action, detail, diff)
    reasons.extend(
        _reason(action, change["kind"], change["level"], "action binding changed")
        for change in detail["changes"]
        if change["kind"] in _BINDING_KINDS
    )
    return reasons


def affected_rules(rules, diff):
    """Map rule IDs to the catalog changes that affect them."""
    affected, unaffected = [], []
    for rule_id, rule in rules:
        reasons = rule_impact(rule, diff)
        if reasons:
            affected.append({"id": rule_id, "action": rule.get("action"), "reasons": reasons})
        else:
            unaffected.append(rule_id)
    return {
        "affected": affected,
        "unaffected": unaffected,
        "affected_ids": [item["id"] for item in affected],
        "unaffected_ids": unaffected,
    }


# ---------------------------------------------------------------------------
# Reuse decisions
# ---------------------------------------------------------------------------

_REUSE_RANK = {"reusable": 0, "recompile": 1, "blocked": 2}
_REUSE_BY_LEVEL = {BREAKING: "blocked", REVIEW: "recompile"}


def _decision_for_level(level):
    return _REUSE_BY_LEVEL.get(level, "reusable")


def _catalog_reuse(action, detail):
    """(level, reasons) implied by the catalog change alone."""
    if detail["status"] == "removed":
        message = "rules for a removed action are blocked"
        return BREAKING, [_reason(action, "action_removed", BREAKING, message)]
    if detail["status"] == "renamed":
        message = "rules for a renamed action must be recompiled and remapped"
        target = detail.get("renamed_to")
        return BREAKING, [_reason(action, "action_renamed", REVIEW, message, to=target)]
    return _detail_level(detail), list(detail["changes"])


def _catalog_decisions(diff, rules):
    by_action = {}
    for rule_id, rule in rules:
        by_action.setdefault(rule.get("action"), []).append(rule_id)
    decisions = {}
    for action, detail in sorted(diff["actions"].items()):
        if detail["status"] == "added":
            continue
        level, reasons = _catalog_reuse(action, detail)
        decisions[action] = {
            "decision": _decision_for_level(level),
            "reasons": reasons,
            "rule_ids": list(by_action.get(action, [])),
        }
    return decisions


def _apply_rule_impact(decisions, rule_id, rule, diff):
    """Escalate (never relax) the rule's action decision by what affects the rule."""
    action = rule.get("action")
    impact = rule_impact(rule, diff)
    decision = decisions.get(action)
    if decision is None:
        decision = decisions[action] = {"decision": "blocked", "reasons": [], "rule_ids": []}
    if rule_id not in decision["rule_ids"]:
        decision["rule_ids"].append(rule_id)
    target = _decision_for_level(_worst(reason["level"] for reason in impact))
    if _REUSE_RANK[target] > _REUSE_RANK[decision["decision"]]:
        decision["decision"] = target
    for reason in impact:
        if reason not in decision["reasons"]:
            decision["reasons"].append(reason)


def reuse_decision(diff, rules=None):
    """Per-action reuse: reusable, recompile, or blocked.

    ``reusable`` means previously verified rules and scenarios can be reused
    as the baseline for delta review. ``recompile`` means the change may widen
    the catalog domain and must be reviewed. ``blocked`` means rules for that
    action must not execute under the new catalog.
    """
    rules = list(rules or [])
    decisions = _catalog_decisions(diff, rules)
    for rule_id, rule in rules:
        _apply_rule_impact(decisions, rule_id, rule, diff)
    groups = {"reusable": [], "recompile": [], "blocked": []}
    for decision in decisions.values():
        groups[decision["decision"]].extend(decision["rule_ids"])
    ordered = {action: decisions[action] for action in sorted(decisions)}
    return {
        "actions": ordered,
        "reusable": groups["reusable"],
        "recompile": groups["recompile"],
        "blocked": groups["blocked"],
    }


# ---------------------------------------------------------------------------
# Expansion gate
# ---------------------------------------------------------------------------


def _gate(action, allowed, status, kind, level, message, *, witness=None):
    return {
        "action": action,
        "allowed": allowed,
        "status": status,
        "witness": witness,
        "reasons": [{"path": None, "kind": kind, "level": level, "message": message}],
    }


def _blocked(action, kind, level, message):
    return _gate(action, False, "blocked", kind, level, message)


def _proven(action, kind, message):
    return _gate(action, True, "proven_no_expansion", kind, COMPATIBLE, message)


def _rule_multiset(rules):
    return sorted((rule_id, canonical(rule)) for rule_id, rule in rules)


def _contains_multiset(container, items):
    remaining = list(container)
    for item in items:
        if item not in remaining:
            return False
        remaining.remove(item)
    return True


def smt_expansion_witness(action, old_rules, new_rules, old_registry, new_registry):
    """Look for a request allowed by the new rules but not by the old ones.

    The query runs over the new registry's normalized request domain, so it is
    sound for rule-set expansion under narrowing or unchanged schemas. A
    widening schema change is never treated as proven safe by this witness.
    """
    try:
        import z3
        from generic_smt import model_for, rule_predicate, solve
        from schema_tree import layout
        import policy_operators  # noqa: F401 - missing dependency means "unavailable"
    except ImportError:
        return "unavailable", None
    try:
        solver, symbols, permit_new, _, _, _, _ = model_for(new_registry, action, new_rules)
        plan = layout(new_registry, action)
        grants, restrictions, denials = [], [], []
        for rule_id, rule in old_rules:
            if rule["action"] != action:
                continue
            validate_rule(rule, new_registry)
            predicate = rule_predicate(rule, plan, symbols)
            if rule["effect"] in ("allow", "allow_only"):
                grants.append(predicate)
            if rule["effect"] in ("require", "allow_only"):
                restrictions.append(predicate)
            if rule["effect"] == "deny":
                denials.append(z3.Not(predicate))
        old_permit = z3.And(
            z3.Or(*grants) if grants else z3.BoolVal(False), *restrictions, *denials
        )
        model = solve(solver, z3.And(permit_new, z3.Not(old_permit)))
        return ("sat", str(model)) if model is not None else ("unsat", None)
    except (ValueError, RuntimeError):
        return "unknown", None


def _default_witness(action, old_rules, new_rules, old_registry, new_registry):
    if old_registry is None or new_registry is None:
        return "unavailable", None
    return smt_expansion_witness(action, old_rules, new_rules, old_registry, new_registry)


def _rules_for(action, rules):
    return [
        (rule_id, rule)
        for rule_id, rule in rules
        if isinstance(rule, dict) and rule.get("action") == action
    ]


def _catalog_block(action, detail):
    """The refusal that follows from the catalog change alone, else None."""
    if detail is None:
        return _blocked(action, "unknown_action", BREAKING, "action is not part of the catalog")
    if detail["status"] == "removed":
        message = "removed actions must stop executing; no activation"
        return _blocked(action, "action_removed", BREAKING, message)
    if detail["status"] == "renamed":
        message = "renamed actions require explicit rule remapping and review"
        return _blocked(action, "action_renamed", REVIEW, message)
    if _detail_level(detail) == BREAKING:
        message = "breaking schema, route or target change"
        return _blocked(action, "breaking_catalog_change", BREAKING, message)
    return None


def _invalid_baseline_block(action, old_rules, new_registry):
    for rule_id, rule in old_rules:
        try:
            validate_rule(rule, new_registry)
        except ValueError:
            message = "baseline rule " + str(rule_id) + " is invalid under the new registry"
            return _blocked(action, "old_rule_invalid", BREAKING, message)
    return None


def _missing_field_block(action, detail, diff, old_rules, new_rules):
    """Block rules referencing a field that the new registry no longer has."""
    old_index = _fingerprint_index(detail, diff, "old")
    new_index = _fingerprint_index(detail, diff, "new")
    for scope, rules in (("baseline", old_rules), ("candidate", new_rules)):
        for rule_id, rule in rules:
            for path in rule_field_paths(rule.get("condition", True)):
                template = _template_path(path)
                if template not in new_index and (scope == "candidate" or template in old_index):
                    message = (
                        scope
                        + " rule "
                        + str(rule_id)
                        + " references a field absent from the new registry"
                    )
                    return _blocked(action, "rule_field_missing", BREAKING, message)
    return None


def _witness_gate(action, status, model):
    if status == "unsat":
        message = "SMT query found no request allowed by the new rules but not the old"
        return _proven(action, "smt_no_expansion", message)
    if status == "sat":
        message = "SMT found a request allowed by the new rules but not the old"
        return _gate(
            action,
            False,
            "expansion_witness",
            "smt_expansion",
            REVIEW,
            message,
            witness=model,
        )
    message = "no non-expansion proof was produced; do not activate automatically"
    return _gate(action, False, "inconclusive", "smt_" + str(status), REVIEW, message)


def expansion_gate(
    action, diff, old_rules, new_rules, *, old_registry=None, new_registry=None, witness=None
):
    """Decide whether automatic activation is permitted for one action.

    Automatic activation requires a compatible (non-widening) catalog change
    and a proof that the new rules permit nothing the old rules did not. The
    textual proof covers a subset of unchanged rules; the SMT witness is used
    otherwise. ``witness`` is injectable for tests and returns
    ``(status, model)`` with status ``sat``/``unsat``/``unknown``/``unavailable``.
    """
    old_rules = _rules_for(action, old_rules)
    new_rules = _rules_for(action, new_rules)
    detail = diff["actions"].get(action)
    refusal = _catalog_block(action, detail)
    if refusal is None and new_registry is not None:
        refusal = _invalid_baseline_block(action, old_rules, new_registry)
    if refusal is not None:
        return refusal
    grants = [rule for _, rule in new_rules if rule["effect"] in ("allow", "allow_only")]
    if not grants:
        message = "the new rules contain no grant, so nothing new can be allowed"
        return _proven(action, "no_new_grant", message)
    refusal = _missing_field_block(action, detail, diff, old_rules, new_rules)
    if refusal is not None:
        return refusal
    if _detail_level(detail) != COMPATIBLE:
        message = (
            "catalog change may widen the request domain; automatic activation requires review"
        )
        return _gate(action, False, "inconclusive", "widening_catalog_change", REVIEW, message)
    if _contains_multiset(_rule_multiset(old_rules), _rule_multiset(new_rules)):
        return _proven(action, "rule_subset", "new rules are a subset of the reviewed baseline")
    status, model = (witness or _default_witness)(
        action, old_rules, new_rules, old_registry, new_registry
    )
    return _witness_gate(action, status, model)
