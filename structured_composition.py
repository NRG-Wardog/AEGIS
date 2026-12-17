"""Structured composition over a declared finite base layout.

The base domain defines the policy-visible fields. Branches restrict that
domain, never introduce unmodeled properties. Concrete evaluation and the
SMT formula use identical normalized branches. No lossy merge of allOf.
"""
from schema_composition import KEYS
from schema_tree import OPTIONAL,strip_nullable
from generic_policy import need

def base(s):return {k:v for k,v in s.items() if k not in KEYS}

def compatible_shape(parent,child):
    from schema_tree import fields,is_map
    need(parent["type"]==child["type"],"composition branch changes field type")
    need(not isinstance(parent["type"],list),"nested heterogeneous union in composition branch unsupported")
    need(not child.get("nullable") or parent.get("nullable"),"branch introduces null outside base")
    if parent["type"]=="object":
        need(not is_map(parent) and not is_map(child),"map composition unsupported")
        a,b=fields(strip_nullable(base(parent))),fields(strip_nullable(base(child)))
        need(set(b)<=set(a),"composition branch introduces unmodeled field")
        for k in b:compatible_shape(a[k],b[k])
    elif parent["type"]=="array":
        need(child["maxItems"]<=parent["maxItems"],"branch exceeds array layout")
        compatible_shape(parent["items"],child["items"])
    return child

def normalize(raw,depth):
    from schema_tree import normalize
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
                branch={"type":"array","items":result["items"],"minItems":result["minItems"],"maxItems":result["maxItems"],**child}
            # normalize() recursively checks each branch.
            c=normalize(branch,depth+1)
            out.append(compatible_shape(result,c))
        result[key]=out
    return result

def concrete(s,v):
    from schema_tree import validate_node,fields
    def branch(spec):
        try:
            if spec["type"]=="object":
                # Closed branches reject keys not declared in that branch.
                props=fields(strip_nullable(base(spec)))
                need(set(v)<=set(props) and all(k in v for k,x in props.items() if not x.get(OPTIONAL)),"branch property mismatch")
                for k,x in props.items():
                    if k in v:validate_node(x,v[k])
                return concrete(spec,v)
            validate_node(spec,v);return True
        except ValueError:return False
    for key in KEYS:
        if key not in s:continue
        n=sum(branch(x) for x in s[key])
        if key=="allOf" and n!=len(s[key]) or key=="anyOf" and n==0 or key=="oneOf" and n!=1:return False
    return True

def symbolic(plan,path,s,symbols,literal):
    import z3
    from schema_tree import fields,SCALARS
    from schema_composition import symbolic as scalar_constraints
    def guard(gs):
        return z3.And(*[symbols[k]==literal(v) if op=="eq" else symbols[k]>literal(v) for k,op,v in gs])
    def branch(p,spec):
        parent,exists,known=plan.nodes[p]
        g=guard(known)
        if spec["type"] in SCALARS:
            q=scalar_constraints(spec,symbols[p],literal)
        elif spec["type"]=="null":q=z3.BoolVal(True)
        elif spec["type"]=="object":
            terms=[]
            branch_fields=fields(strip_nullable(base(spec)))
            for k in fields(strip_nullable(base(parent))):
                if k not in branch_fields:terms.append(z3.Not(guard(plan.nodes[p+"."+k][1])))
            for k,child in branch_fields.items():
                cp=p+"."+k
                _,ce,_=plan.nodes[cp]
                present=guard(ce)
                if not child.get(OPTIONAL):terms.append(present)
                terms.append(z3.Implies(present,branch(cp,child)))
            q=z3.And(*terms,composition(p,spec))
        else:
            count=symbols[p+".__count"]
            q=z3.And(count>=spec["minItems"],count<=spec["maxItems"],
                     *[z3.Implies(count>i,branch(p+"."+str(i),spec["items"])) for i in range(spec["maxItems"])],
                     composition(p,spec))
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
