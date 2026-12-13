"""Executable predicate IR: the same lowered expressions feed the gateway and SMT translator."""
def V(name):return ("var",name)
def E(a,b):return ("eq",a,b)
def L(a,b):return ("le",a,b)
def N(a):return ("not",a)
def A(*a):return ("and",*a)
def O(*a):return ("or",*a)
def I(a,b):return O(N(a),b)
def member(a,values):return O(*(E(a,v) for v in values))
def evaluate(x,ctx):
    if not isinstance(x,tuple):return x
    op,*args=x
    if op=="var":return ctx[args[0]]
    if op=="and":return all(evaluate(a,ctx) for a in args)
    if op=="or":return any(evaluate(a,ctx) for a in args)
    if op=="not":return not evaluate(args[0],ctx)
    a,b=(evaluate(y,ctx) for y in args)
    if op=="eq":return a==b
    if op=="le":return a<=b
    raise ValueError("unknown predicate")
def lower(ir,tools):
    t=V("tool");classification=V("classification");checks=[("unknown_tool",member(t,tools))]
    approval=[]
    explicit=[r["params"]["tool"] for r in ir["controls"] if r["kind"]=="tool_allow"]
    # Explicit permits do not shadow tools governed by other positive constraints.
    governed=set(explicit)
    for r in ir["controls"]:
        p=r["params"];k=r["kind"]
        if k=="step_up":governed.add(p["tool"])
        elif k=="human_approval":
            governed.update(p["tools"])
            if p["mutates"]:governed.update(name for name,meta in tools.items() if meta["mutates"])
        elif k=="data_route":governed.update(("route_pan","route_public"))
        elif k=="business_hours":governed.add("read_pii")
        elif k=="egress_approval":governed.add("external_api")
        elif k=="provenance":governed.add("install_skill")
    if explicit:checks.append(("tool_allow",member(t,sorted(governed))))
    # Session end takes priority for clear denial evidence.
    if any(r["kind"]=="session_end" for r in ir["controls"]):
        checks.append(("session_end",N(A(V("ended"),V("elevated")))))
    for r in ir["controls"]:
        k=r["kind"];p=r["params"]
        if k=="tool_deny":checks.append((k,N(E(t,p["tool"]))))
        elif k=="step_up":checks.append((k,I(E(t,p["tool"]),A(V("step_exists"),L(0,V("age")),L(V("age"),p["seconds"])))))
        elif k=="data_route":
            # Conservative local route registry: PAN may reach only the trusted
            # synthetic payments service, never an arbitrary destination.
            allowed_routes=[d for d in ("payments",) if d not in p["destinations"]]
            checks.append((k,I(E(classification,p["classification"]),member(V("destination"),allowed_routes))))
        elif k=="business_hours":
            if p["timezone"]!="UTC":raise ValueError("unsupported timezone")
            checks.append((k,I(E(classification,p["classification"]),A(member(V("weekday"),p["weekdays"]),L(p["start_hour"],V("hour")),N(L(p["end_hour"],V("hour")))))))
        elif k=="egress_approval":approval.append(A(E(t,"external_api"),N(member(V("host"),p["allowlist"]))))
        elif k=="human_approval":approval.append(O(member(t,p["tools"]),A(p["mutates"],V("mutates"))))
        elif k=="provenance":checks.append((k,I(E(t,"install_skill"),V("reviewed"))))
        elif k not in ("session_end","tool_allow"):raise ValueError("unsupported control")
    return checks,O(*approval)
def decision(checks,required,ctx):
    for label,expr in checks:
        if not evaluate(expr,ctx):return False,label,False
    needs=evaluate(required,ctx)
    if needs and not ctx["approved"]:return False,"approval",True
    return True,"allowed",needs
