"""Registry-driven typed authorization language; no action-specific code."""
import json
import math
import re
from decimal import Decimal
from action_registry import canonical, sha

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}")
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
KINDS = {"boolean", "integer", "number", "string"}
COMPARE = {"eq", "ne", "lt", "le", "gt", "ge"}
from aegis_limits import MAX_RULES,MAX_ACTIONS,MAX_SCHEMA_FIELDS,MAX_REGISTRY_BYTES
MAX_DEPTH = 16
MAX_NODES = 256

def need(test, message):
    if not test:
        raise ValueError(message)

def strict_json(raw):
    def pairs(items):
        result={}
        for key,value in items:
            need(key not in result,"duplicate JSON key")
            result[key]=value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON number")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)

def numeric(value):
    return type(value) in (int, float) and (type(value) is int or math.isfinite(value)) and abs(value) <= 10**18

def primitive(value, kind):
    return (type(value) is bool if kind == "boolean" else
            type(value) is int and numeric(value) if kind == "integer" else
            numeric(value) if kind == "number" else
            isinstance(value, str) and len(value) <= 4096)

def number(value):
    return Decimal(str(value))

def scalar_schema(raw):
    need(isinstance(raw, dict), "invalid field schema")
    allowed = {"type", "description", "title", "default", "examples", "enum",
               "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength"}
    need(set(raw) <= allowed and raw.get("type") in KINDS, "unsupported field schema")
    kind = raw["type"]
    out = {"type": kind}
    for key in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if key in raw:
            need(kind in ("integer", "number") and numeric(raw[key]), "invalid numeric constraint")
            out[key] = raw[key]
    for key in ("minLength", "maxLength"):
        if key in raw:
            need(kind == "string" and type(raw[key]) is int and 0 <= raw[key] <= 4096, "invalid length constraint")
            out[key] = raw[key]
    if "enum" in raw:
        values = raw["enum"]
        need(isinstance(values, list) and 0 < len(values) <= 128 and all(primitive(v, kind) for v in values),
             "invalid enum")
        out["enum"] = values
    return out

def schema_field(raw):
    from schema_tree import normalize
    return normalize(raw)

def object_schema(raw):
    from schema_tree import fields
    return fields(raw)

def load_registry(raw):
    need(isinstance(raw, dict), "registry must be an object")
    if "tools" in raw and "contextSchema" in raw:
        need(set(raw) == {"tools", "contextSchema"}, "invalid registry wrapper")
        tools, context = raw["tools"], object_schema(raw["contextSchema"])
    else:
        tools, context = raw, {}
    need(isinstance(tools, dict) and 0 < len(tools) <= MAX_ACTIONS, "registry tool limit")
    result = {}
    for name, spec in sorted(tools.items()):
        need(NAME.fullmatch(name) and isinstance(spec, dict) and set(spec) <= {"description", "inputSchema"},
             "invalid tool specification")
        description = spec.get("description", "")
        need(isinstance(description, str) and len(description) <= 4000, "invalid tool description")
        result[name] = {"description": description, "args": object_schema(spec["inputSchema"]),
                        "schema_sha256":sha(spec["inputSchema"])}
    return {"tools": result, "context": context}

def read_registry(path):
    with open(path, encoding="utf-8") as file:
        raw=file.read(MAX_REGISTRY_BYTES+1)
        need(len(raw)<=MAX_REGISTRY_BYTES,"registry size limit")
        return load_registry(strict_json(raw))

def validate_scalar(field,value):
    kind=field["type"]
    need(primitive(value,kind),"invalid field type")
    if "enum" in field:
        need(value in field["enum"],"enum mismatch")
    if kind in ("integer","number"):
        n=number(value)
        for key,pred in (("minimum",lambda a,b:a>=b),("maximum",lambda a,b:a<=b),
                         ("exclusiveMinimum",lambda a,b:a>b),("exclusiveMaximum",lambda a,b:a<b)):
            if key in field: need(pred(n,number(field[key])),"numeric bound")
    elif kind=="string":
        need(field.get("minLength",0)<=len(value)<=field.get("maxLength",4096),"string bound")

def validate_values(spec,values):
    from schema_tree import validate
    return validate(spec,values)

def field_types(registry,action):
    from schema_tree import layout
    need(action in registry["tools"],"unknown action")
    return layout(registry,action).types()

def compatible(a, b):
    return a == b or {a,b} <= {"integer", "number"}

def validate_rule(rule, registry):
    need(isinstance(rule, dict) and set(rule) == {"effect", "action", "condition"}, "invalid generic rule")
    effect, action = rule["effect"], rule["action"]
    need(effect in ("allow", "deny", "require", "allow_only") and isinstance(action, str), "invalid rule effect/action")
    from schema_tree import layout
    plan=layout(registry,action)
    need(all(not guards for _,guards in plan.slots.values()) and all(s["type"] in KINDS for group in plan.roots.values() for s in group.values()),"structured policy requires extended symbolic engine")
    types = plan.types()
    count = [0]
    def term(node):
        need(isinstance(node, dict) and len(node) == 1, "invalid term")
        if "field" in node:
            name = node["field"]
            need(isinstance(name, str) and name in types, "unknown field")
            return types[name]
        need("value" in node, "invalid literal")
        val = node["value"]
        for kind in ("boolean", "integer", "number", "string"):
            if primitive(val, kind):
                return kind
        raise ValueError("unsupported literal")
    def expr(node, depth=0):
        count[0] += 1
        need(depth <= MAX_DEPTH and count[0] <= MAX_NODES, "predicate complexity limit")
        if type(node) is bool:
            return
        need(isinstance(node, dict) and isinstance(node.get("op"), str), "invalid predicate")
        op = node["op"]
        if op in ("and", "or"):
            args = node.get("args")
            need(set(node) == {"op", "args"} and isinstance(args, list) and 2 <= len(args) <= 32, "invalid connective")
            for item in args:
                expr(item, depth+1)
        elif op == "not":
            need(set(node) == {"op", "arg"}, "invalid negation")
            expr(node["arg"], depth+1)
        elif op in COMPARE:
            need(set(node) == {"op", "left", "right"}, "invalid comparison")
            a,b = term(node["left"]),term(node["right"])
            need(compatible(a,b), "comparison type mismatch")
            need(op in ("eq","ne") or {a,b} <= {"integer","number"}, "ordered comparison requires numbers")
        elif op == "in":
            need(set(node) == {"op","left","values"} and isinstance(node["values"], list)
                 and 0 < len(node["values"]) <= 128, "invalid membership")
            a = term(node["left"])
            need(all(compatible(a,term({"value":v})) for v in node["values"]), "membership type mismatch")
        else:
            raise ValueError("unsupported predicate operator")
    expr(rule["condition"])
    return rule

def evaluate(expr, values):
    if type(expr) is bool:
        return expr
    op = expr["op"]
    if op == "and": return all(evaluate(x,values) for x in expr["args"])
    if op == "or": return any(evaluate(x,values) for x in expr["args"])
    if op == "not": return not evaluate(expr["arg"],values)
    def term(t):
        v = values[t["field"]] if "field" in t else t["value"]
        return number(v) if numeric(v) else v
    a = term(expr["left"])
    if op == "in": return any(a == term({"value":v}) for v in expr["values"])
    b = term(expr["right"])
    return {"eq":lambda:a==b,"ne":lambda:a!=b,"lt":lambda:a<b,"le":lambda:a<=b,
            "gt":lambda:a>b,"ge":lambda:a>=b}[op]()

def decide(registry, rules, action, args, context):
    need(action in registry["tools"], "unknown action")
    validate_values(registry["tools"][action]["args"],args)
    validate_values(registry["context"],context)
    values = {**{"arg."+k:v for k,v in args.items()},**{"ctx."+k:v for k,v in context.items()}}
    granted = False
    for rid,rule in rules:
        if rule["action"] != action:
            continue
        effect, match = rule["effect"], evaluate(rule["condition"],values)
        if effect == "deny" and match:
            return False, "Denied by "+rid
        if effect in ("require","allow_only") and not match:
            return False, "Required condition not met: "+rid
        if effect in ("allow","allow_only") and match:
            granted = True
    return (True,"Explicit grant and all restrictions satisfied") if granted else (False,"No applicable grant")

def render_condition(e):
    if type(e) is bool:
        return "always" if e else "never"
    op=e["op"]
    if op in ("and","or"):
        return "(" + (" "+op.upper()+" ").join(render_condition(x) for x in e["args"]) + ")"
    if op=="not": return "NOT ("+render_condition(e["arg"])+")"
    def t(x): return x["field"] if "field" in x else canonical(x["value"])
    if op=="in": return t(e["left"])+" IN "+canonical(e["values"])
    return t(e["left"])+" "+{"eq":"==","ne":"!=","lt":"<","le":"<=","gt":">","ge":">="}[op]+" "+t(e["right"])

def summary(rule):
    effect = {"allow":"Grant","deny":"Deny","require":"Require (does not grant)",
              "allow_only":"Grant only when; also restrict every other grant"}[rule["effect"]]
    return effect+" for "+rule["action"]+": "+render_condition(rule["condition"])+". Default deny; restrictions override grants."
