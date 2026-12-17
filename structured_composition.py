"""Structured composition over a declared finite base layout.

The base domain defines the policy-visible fields. Branches restrict that
domain, never introduce unmodeled properties. Concrete evaluation and the
SMT formula use identical normalized branches. No lossy merge of allOf.
"""
from schema_composition import KEYS
from schema_tree import OPTIONAL,strip_nullable,DEPENDENT,CONDITIONAL
from generic_policy import need

def base(s):
    return {k:v for k,v in s.items() if k not in KEYS and k not in CONDITIONAL}

def compatible_shape(parent,child):
    from schema_tree import fields,is_map,item_at,ABSENT
    if parent.get(ABSENT) or child.get(ABSENT):
        need(parent.get(ABSENT) and child.get(ABSENT),"absence mismatch in composition branch")
        return child
    need(parent["type"]==child["type"],"composition branch changes field type")
    need(not isinstance(parent["type"],list),"nested heterogeneous union in composition branch unsupported")
    need(not child.get("nullable") or parent.get("nullable"),"branch introduces null outside base")
    if parent["type"]=="object":
        need(not is_map(parent) and not is_map(child),"map composition unsupported")
        a,b=fields(strip_nullable({k:v for k,v in base(parent).items() if k not in DEPENDENT})),fields(strip_nullable({k:v for k,v in base(child).items() if k not in DEPENDENT}))
        need(set(b)<=set(a),"composition branch introduces unmodeled field")
        for k in b:compatible_shape(a[k],b[k])
    elif parent["type"]=="array":
        need(child["maxItems"]<=parent["maxItems"],"branch exceeds array layout")
        for i in range(child["maxItems"]):compatible_shape(item_at(parent,i),item_at(child,i))
    return child

def branch_schema(parent,child,depth):
    """Normalize a conditional/contains branch against the parent's finite layout."""
    from schema_tree import normalize,strip_nullable,strip_optional,is_map,item_at,ABSENT
    from aegis_limits import MAX_SCHEMA_DEPTH
    need(depth<=MAX_SCHEMA_DEPTH,"conditional branch depth limit")
    need(isinstance(child,dict),"invalid conditional branch")
    p=strip_nullable(base(parent))
    if p["type"]=="object":
        need(not is_map(p),"conditional dictionary branch unsupported")
        need(isinstance(child.get("properties",{}),dict) and isinstance(child.get("required",[]),list)
            and all(isinstance(k,str) for k in child.get("required",[])),"invalid conditional branch")
        openness=child.get("additionalProperties",None)
        need(openness is None or openness is False,"conditional object openness unsupported")
        props={} if openness is False else {k:strip_optional(v) for k,v in p.get("properties",{}).items()}
        need(not any(k in child for k in ("propertyNames","minProperties","maxProperties")),"conditional object openness unsupported")
        merged=dict(props)
        for k,v in child.get("properties",{}).items():
            need(k in p.get("properties",{}),"conditional branch introduces unmodeled field")
            if p["properties"][k].get(ABSENT):
                need(k not in child.get("required",[]),"conditional requires absent field")
                continue
            merged[k]=branch_schema(p["properties"][k],v,depth+1)
        branch={"type":"object","properties":merged,"required":list(child.get("required",[])),"additionalProperties":False}
        for k,v in child.items():
            if k not in ("properties","required"):branch[k]=v
        need(branch.get("type")=="object","heterogeneous conditional branch unsupported")
    elif p["type"]=="array":
        branch={k:p[k] for k in ("type","items","prefixItems","minItems","maxItems") if k in p}
        override=dict(child)
        if "prefixItems" in override:
            raw=override.pop("prefixItems")
            need(isinstance(raw,list) and len(raw)<=p["maxItems"],"conditional tuple exceeds layout")
            branch["prefixItems"]=[branch_schema(item_at(p,i),x,depth+1) for i,x in enumerate(raw)]
        if "items" in override:
            raw=override.pop("items")
            need(isinstance(raw,dict),"invalid conditional item schema")
            branch["items"]=branch_schema(p["items"],raw,depth+1)
        branch.update(override)
        need(branch.get("type")=="array","heterogeneous conditional branch unsupported")
    else:
        branch={**p,**child}
        need(branch.get("type")==p["type"],"heterogeneous conditional branch unsupported")
    c=normalize(branch,depth+1)
    return compatible_shape(parent,c)

def normalize(raw,depth):
    from schema_tree import normalize,is_map
    from aegis_limits import MAX_SCHEMA_DEPTH
    need(depth<=MAX_SCHEMA_DEPTH,"composition nesting limit")
    result=normalize(base(raw),depth)
    need(result["type"] in ("array","object") and not result.get("nullable"),"structured composition needs nonnullable base")
    for key in KEYS:
        if key not in raw:continue
        children=raw[key]
        need(isinstance(children,list) and 0<len(children)<=32,"composition branch budget")
        out=[]
        for child in children:
            need(isinstance(child,dict),"invalid composition branch")
            # Restriction-only object branches are expressed against the
            # explicitly declared closed base; omitted properties are allowed
            # by the branch (but still validated by the base).
            if result["type"]=="object":
                need(not is_map(result),"map composition unsupported")
                need(child.get("additionalProperties") is False and not any(k in child for k in ("propertyNames","minProperties","maxProperties")),"branch object openness unsupported")
                branch={"type":"object","properties":{}, "required":[]}
                branch.update(child)
                need(branch["type"]=="object","heterogeneous composition unsupported")
                need(set(branch.get("required",[]))<=set(result["properties"]),"unknown required branch field")
                props=dict(branch["properties"])
                for k in branch["required"]:
                    if k not in props:props[k]=result["properties"][k]
                branch["properties"]=props
                branch["additionalProperties"]=False
            else:
                branch={k:result[k] for k in ("type","items","prefixItems","minItems","maxItems") if k in result}
                branch.update(child)
            # normalize() recursively checks each branch.
            c=normalize(branch,depth+1)
            out.append(compatible_shape(result,c))
        result[key]=out
    need(not any(k in raw for k in ("then","else")) or "if" in raw,"then/else require if")
    if "if" in raw:
        need("then" in raw or "else" in raw,"if requires then or else")
        result["if"]=branch_schema(result,raw["if"],depth)
    for key in ("then","else"):
        if key in raw: result[key]=branch_schema(result,raw[key],depth)
    return result

def concrete(s,v):
    from schema_tree import matches
    for key in KEYS:
        if key not in s:continue
        n=sum(matches(x,v) for x in s[key])
        if key=="allOf" and n!=len(s[key]) or key=="anyOf" and n==0 or key=="oneOf" and n!=1:return False
    return True

def symbolic(plan,path,s,symbols,literal):
    import z3
    from schema_tree import fields,SCALARS,item_at,object_fields,ABSENT
    from schema_composition import symbolic as scalar_constraints
    def guard(gs):
        return z3.And(*[symbols[k]==literal(v) if op=="eq" else symbols[k]>literal(v) for k,op,v in gs])
    def present(p,k):
        return guard(plan.nodes[p+"."+k][1])
    def extra(p,spec):
        terms=[]
        for trigger,deps in spec.get("dependentRequired",{}).items():
            terms.append(z3.Implies(present(p,trigger),z3.And(*[present(p,d) for d in deps])))
        for trigger,dep in spec.get("dependentSchemas",{}).items():
            terms.append(z3.Implies(present(p,trigger),branch(p,dep)))
        if "if" in spec:
            condition=branch(p,spec["if"])
            if "then" in spec:terms.append(z3.Implies(condition,branch(p,spec["then"])))
            if "else" in spec:terms.append(z3.Implies(z3.Not(condition),branch(p,spec["else"])))
        if spec.get("uniqueItems"):
            for i in range(spec["maxItems"]):
                for j in range(i+1,spec["maxItems"]):
                    a,b=item_at(spec,i),item_at(spec,j)
                    sa,sb=symbols[p+"."+str(i)],symbols[p+"."+str(j)]
                    if a["type"]==b["type"] or {a["type"],b["type"]}<={"integer","number"}:
                        if sa.sort()!=sb.sort():
                            if sa.sort()==z3.IntSort():sa=z3.ToReal(sa)
                            elif sb.sort()==z3.IntSort():sb=z3.ToReal(sb)
                        terms.append(z3.Implies(symbols[p+".__count"]>j,sa!=sb))
        if "contains" in spec:
            count=symbols[p+".__count"]
            found=[z3.And(count>i,branch(p+"."+str(i),spec["contains"])) for i in range(spec["maxItems"])]
            total=z3.Sum(*[z3.If(x,1,0) for x in found]) if found else z3.IntVal(0)
            terms.extend([total>=spec["minContains"],total<=spec["maxContains"]])
        return terms
    def branch(p,spec):
        parent,exists,known=plan.nodes[p]
        if parent.get(ABSENT):return z3.BoolVal(False)
        g=guard(known)
        if spec["type"] in SCALARS:
            q=scalar_constraints(spec,symbols[p],literal)
        elif spec["type"]=="null":q=z3.BoolVal(True)
        elif spec["type"]=="object":
            terms=[]
            branch_fields=object_fields(spec)
            for k in object_fields(parent):
                if k not in branch_fields:terms.append(z3.Not(guard(plan.nodes[p+"."+k][1])))
            for k,child in branch_fields.items():
                cp=p+"."+k
                _,ce,_=plan.nodes[cp]
                presence=guard(ce)
                if not child.get(OPTIONAL):terms.append(presence)
                terms.append(z3.Implies(presence,branch(cp,child)))
            terms.extend(extra(p,spec))
            q=z3.And(*terms)
        else:
            count=symbols[p+".__count"]
            terms=[count>=spec["minItems"],count<=spec["maxItems"],
                   *[z3.Implies(count>i,branch(p+"."+str(i),item_at(spec,i))) for i in range(spec["maxItems"])],
                   *extra(p,spec)]
            q=z3.And(*terms)
        if parent.get("nullable"):
            return z3.And(guard(exists),z3.Or(z3.And(g,q),symbols[p+".__null"] if spec.get("nullable") else z3.BoolVal(False)))
        return z3.And(g,q)
    def composition(p,spec):
        terms=[]
        for key in KEYS:
            if key not in spec:continue
            xs=[branch(p,x) for x in spec[key]]
            terms.append(z3.And(*xs) if key=="allOf" else z3.Or(*xs) if key=="anyOf" else z3.Sum(*[z3.If(x,1,0) for x in xs])==1)
        return z3.And(*terms)
    return composition(path,s)
