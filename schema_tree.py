"""Recursive schema model and finite symbolic layout shared by compiler and runtime.

Only supported, closed JSON Schema constructs are accepted. Arrays have a
signed effective bound. Missing and null are distinct; optional leaves are
undefined, never silently converted into a meaningful policy value.
"""
from aegis_limits import MAX_SCHEMA_FIELDS,MAX_SCHEMA_DEPTH,DEFAULT_ARRAY_ITEMS,MAX_SYMBOLS
OPTIONAL="x-aegis-optional"
RESERVED={"__present","__null","__count","__variant"}
SCALARS={"boolean","integer","number","string"}

def is_map(s):
    return s.get("type")=="object" and isinstance(s.get("additionalProperties"),dict)

def map_items(s):
    return {"type":"object","properties":{"key":s["propertyNames"],"value":s["additionalProperties"]},"required":["key","value"],"additionalProperties":False}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def fields(raw,depth=0):
    from generic_policy import FIELD
    require(isinstance(raw,dict) and raw.get("type")=="object","expected object schema")
    require(set(raw)<={"type","properties","required","additionalProperties","description","title","$schema"},"unsupported object schema")
    props=raw.get("properties",{})
    required=raw.get("required",[])
    require(isinstance(props,dict) and len(props)<=MAX_SCHEMA_FIELDS and isinstance(required,list)
        and all(isinstance(k,str) for k in required) and len(set(required))==len(required)
        and set(required)<=set(props),"invalid object properties")
    require(raw.get("additionalProperties",False) is False,"top-level or mixed open object requires an explicit bounded dictionary field")
    out={}
    for name,s in sorted(props.items()):
        require(isinstance(name,str) and FIELD.fullmatch(name) and name not in RESERVED,"unsupported property name")
        require(isinstance(s,dict) and OPTIONAL not in s,"optional marker is internal")
        out[name]=normalize(s,depth+1)
        if name not in required: out[name][OPTIONAL]=True
    return out

def to_object(specs):
    return {"type":"object","properties":{k:strip_optional(s) for k,s in specs.items()},
        "required":sorted(k for k,s in specs.items() if not s.get(OPTIONAL)),
        "additionalProperties":False}

def strip_optional(s):
    return {k:v for k,v in s.items() if k!=OPTIONAL}

def normalize(raw,depth=0):
    from generic_policy import scalar_schema
    require(depth<=MAX_SCHEMA_DEPTH and isinstance(raw,dict),"schema depth/type limit")
    data=dict(raw)
    optional=data.pop(OPTIONAL,False)
    require(type(optional) is bool,"invalid optional marker")
    # OpenAPI 3.0 nullable and JSON Schema null unions.
    nullable=data.pop("nullable",False)
    require(type(nullable) is bool,"invalid nullable marker")
    kind=data.get("type")
    if (kind is None and any(k in data for k in ("oneOf","anyOf"))) or (isinstance(kind,list) and (len(kind)!=2 or "null" not in kind or "oneOf" in data or "anyOf" in data)):
        from schema_union import normalize as normalize_union
        require(not nullable,"use explicit null union branch")
        result=normalize_union(data,depth)
        if optional:result[OPTIONAL]=True
        return result
    if isinstance(kind,list):
        require(len(kind)==2 and kind.count("null")==1 and all(isinstance(x,str) for x in kind),"unsupported type union")
        kind=next(x for x in kind if x!="null")
        nullable=True
        data["type"]=kind
    if kind in ("object","array") and any(k in data for k in ("allOf","anyOf","oneOf")):
        from structured_composition import normalize as structured_normalize
        require(not nullable,"nullable structured composition unsupported")
        result=structured_normalize(data,depth)
    elif kind in SCALARS:
        from schema_composition import normalize as scalar_composition
        result=scalar_composition(data,depth)
    elif is_map(data):
        require(set(data)<={"type","properties","required","additionalProperties","propertyNames","minProperties","maxProperties","description","title"},"unsupported map schema")
        require(not data.get("properties") and not data.get("required"),"mixed fixed/open properties unsupported")
        lo,hi=data.get("minProperties",0),data.get("maxProperties",DEFAULT_ARRAY_ITEMS)
        require(type(lo) is int and type(hi) is int and 0<=lo<=hi<=MAX_SYMBOLS,"map bound")
        key=data.get("propertyNames",{})
        require(isinstance(key,dict) and key.get("type","string")=="string","invalid dictionary key schema")
        key=scalar_schema({"type":"string",**key})
        result={"type":"object","additionalProperties":normalize(data["additionalProperties"],depth+1),
                "propertyNames":key,"minProperties":lo,"maxProperties":hi}
        require(not result["additionalProperties"].get(OPTIONAL),"map values cannot be absent")
    elif kind=="object":
        result=to_object(fields(data,depth))
    elif kind=="array":
        require(set(data)<={"type","items","minItems","maxItems","description","title"},"unsupported array schema")
        lo,hi=data.get("minItems",0),data.get("maxItems",DEFAULT_ARRAY_ITEMS)
        require(type(lo) is int and type(hi) is int and 0<=lo<=hi<=MAX_SYMBOLS,"invalid array bound")
        require(isinstance(data.get("items"),dict) and OPTIONAL not in data["items"],"invalid array item")
        result={"type":"array","items":normalize(data["items"],depth+1),"minItems":lo,"maxItems":hi}
    elif kind=="null":
        require(set(data)<={"type","description","title"} and not nullable,"invalid null schema")
        result={"type":"null"}
    else: raise ValueError("unsupported schema type")
    if nullable:
        # The canonical marker is understood by the same normalize routine.
        result["nullable"]=True
    if optional: result[OPTIONAL]=True
    return result

def validate(specs,values):
    require(isinstance(values,dict) and set(values)<=set(specs)
        and all(k in values for k,s in specs.items() if not s.get(OPTIONAL)),"missing or extra argument/context field")
    for k,v in values.items(): validate_node(specs[k],v)
    return values

def validate_node(s,v):
    from generic_policy import validate_scalar
    from schema_union import is_union,selected
    if is_union(s):selected(s,v);return
    if v is None:
        require(s["type"]=="null" or s.get("nullable"),"unexpected null")
        return
    kind=s["type"]
    if kind in SCALARS: validate_scalar(s,v)
    elif is_map(s):
        require(isinstance(v,dict) and s["minProperties"]<=len(v)<=s["maxProperties"],"dictionary bound/type mismatch")
        for k,x in v.items():validate_node(s["propertyNames"],k);validate_node(s["additionalProperties"],x)
    elif kind=="object":
        from structured_composition import base
        validate(fields(strip_nullable(base(s))),v)
    elif kind=="array":
        require(isinstance(v,list) and s["minItems"]<=len(v)<=s["maxItems"],"array bound/type mismatch")
        for x in v: validate_node(s["items"],x)
    else: raise ValueError("expected null")
    if kind in ("object","array") and any(k in s for k in ("allOf","anyOf","oneOf")):
        from structured_composition import concrete
        require(concrete(s,v),"structured composition mismatch")

def strip_nullable(s):
    return {k:v for k,v in s.items() if k not in (OPTIONAL,"nullable")}

def dummy(s):
    return {"boolean":False,"integer":0,"number":0,"string":""}[s["type"]]

class Layout:
    """Scalar slots with activation guards; identical shape for runtime and Z3."""
    def __init__(self,registry,action):
        self.slots={}
        self.nodes={}
        self.maps={}
        self.unions={}
        self.roots={"arg":registry["tools"][action]["args"],"ctx":registry["context"]}
        for prefix,specs in self.roots.items():
            for name,s in specs.items(): self.walk(prefix+"."+name,s,(),0)
    def slot(self,path,s,guards):
        require(path not in self.slots and len(self.slots)<MAX_SYMBOLS,"symbolic field budget exceeded")
        self.slots[path]=(s,guards)
    def walk(self,path,s,guards,depth):
        require(depth<=MAX_SCHEMA_DEPTH*2,"symbolic nesting limit")
        require(len(self.nodes)<MAX_SYMBOLS,"symbolic node budget exceeded")
        if s.get(OPTIONAL):
            self.slot(path+".__present",{"type":"boolean"},guards)
            guards=guards+((path+".__present","eq",True),)
        exists=guards
        if s.get("nullable"):
            self.slot(path+".__null",{"type":"boolean"},guards)
            guards=guards+((path+".__null","eq",False),)
        from schema_union import is_union
        if is_union(s):
            self.nodes[path]=(s,exists,guards);self.unions[path]=s
            self.slot(path+".__variant",{"type":"integer","minimum":0,"maximum":len(s["oneOf"])-1},guards)
            for i,b in enumerate(s["oneOf"]):self.walk(path+".as_"+b["type"],b,guards+((path+".__variant","eq",i),),depth+1)
            return
        original=s
        if is_map(s):
            self.maps[path]=s
            s={"type":"array","items":map_items(s),"minItems":s["minProperties"],"maxItems":s["maxProperties"]}
        self.nodes[path]=(s,exists,guards)
        if original.get("nullable") and is_map(original):s["nullable"]=True
        kind=s["type"]
        if kind in SCALARS: self.slot(path,strip_nullable(s),guards)
        elif kind=="object":
            from structured_composition import base
            for k,child in fields(strip_nullable(base(s))).items(): self.walk(path+"."+k,child,guards,depth+1)
        elif kind=="array":
            self.slot(path+".__count",{"type":"integer","minimum":s["minItems"],"maximum":s["maxItems"]},guards)
            for i in range(s["maxItems"]):
                self.walk(path+"."+str(i),s["items"],guards+((path+".__count","gt",i),),depth+1)
    def types(self): return {k:s["type"] for k,(s,_) in self.slots.items()}
    def known(self,path,vals):
        return all(vals.get(k)==v if op=="eq" else vals.get(k,0)>v for k,op,v in self.slots[path][1])
    def project(self,args,context):
        validate(self.roots["arg"],args);validate(self.roots["ctx"],context)
        out={k:dummy(s) for k,(s,_) in self.slots.items()}
        def walk(p,s,value,present):
            if s.get(OPTIONAL):
                out[p+".__present"]=present
                if not present: return
            if s.get("nullable"):
                out[p+".__null"]=value is None
                if value is None: return
            from schema_union import is_union,selected
            if is_union(s):
                i=selected(s,value);out[p+".__variant"]=i
                b=s["oneOf"][i];walk(p+".as_"+b["type"],b,value,True);return
            kind=s["type"]
            if kind in SCALARS: out[p]=value
            elif is_map(s):
                out[p+".__count"]=len(value)
                item=map_items(s)
                for i,(k,v) in enumerate(sorted(value.items())):walk(p+"."+str(i),item,{"key":k,"value":v},True)
            elif kind=="object":
                from structured_composition import base
                for k,child in fields(strip_nullable(base(s))).items(): walk(p+"."+k,child,value.get(k),k in value)
            elif kind=="array":
                out[p+".__count"]=len(value)
                for i,v in enumerate(value): walk(p+"."+str(i),s["items"],v,True)
        for prefix,data in (("arg",args),("ctx",context)):
            for k,s in self.roots[prefix].items(): walk(prefix+"."+k,s,data.get(k),k in data)
        return out
    def rebuild(self,vals):
        def node(p,s):
            if s.get("nullable") and vals[p+".__null"]: return None
            from schema_union import is_union
            if is_union(s):
                b=s["oneOf"][vals[p+".__variant"]]
                return node(p+".as_"+b["type"],b)
            if s["type"] in SCALARS: return vals[p]
            if s["type"]=="null": return None
            if is_map(s):
                items=[node(p+"."+str(i),map_items(s)) for i in range(vals[p+".__count"])]
                require(len({x["key"] for x in items})==len(items),"duplicate symbolic dictionary key")
                return {x["key"]:x["value"] for x in items}
            if s["type"]=="array": return [node(p+"."+str(i),s["items"]) for i in range(vals[p+".__count"])]
            from structured_composition import base
            return obj(p,fields(strip_nullable(base(s))))
        def obj(prefix,specs):
            return {k:node(prefix+"."+k,s) for k,s in specs.items() if not s.get(OPTIONAL) or vals[prefix+"."+k+".__present"]}
        args,ctx=obj("arg",self.roots["arg"]),obj("ctx",self.roots["ctx"])
        validate(self.roots["arg"],args);validate(self.roots["ctx"],ctx)
        return args,ctx

def layout(registry,action): return Layout(registry,action)
