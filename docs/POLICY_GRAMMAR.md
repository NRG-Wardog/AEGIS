# Formal policy language — executable subset

The source authoring language is English. Its accepted executable subset is
defined by the typed JSON AST in policy_contract.py, not by arbitrary English.
The following abstract grammar describes this AST (notation: constructor(args);
a list is bracketed; this is not a second textual parser).

    Policy ::= Control+
    Control ::= Allow(Tool) | Deny(Tool)
              | StepUp(Tool, Seconds)
              | HumanApproval(ToolList, Mutates)
              | BusinessHours(PII, UTC, WeekdayList, StartHour, EndHour)
              | DataRoute(PAN, DestinationList)
              | EgressApproval(DenyUnapproved, HostList)
              | SessionEnd(MaximumSeconds, 0)
              | Provenance(FieldList)
    Tool ::= a registered name from action_registry.py
    Seconds ::= integer in [1, 86400]
    MaximumSeconds ::= integer in [1, 3600]
    WeekdayList ::= nonempty unique subset of [0..6]
    StartHour ::= integer in [0, 23]
    EndHour ::= integer in [1, 24], strictly greater than StartHour
    Mutates ::= true | false

Each constructor is encoded as exactly {kind, params, source}; the complete
field names and constraints are enforced by validate_control. The registry
and existing runtime determine available actions and their typed arguments.

## Predicate grammar

    Expr ::= Bool | Int | String | Var(Name)
           | Eq(Expr, Expr) | Le(Expr, Expr)
           | Not(Expr) | And(Expr*) | Or(Expr*)
    Implies(a,b) ::= Or(Not(a), b)
    Member(x,S) ::= Or(Eq(x,s) for s in S)

These are tuple AST nodes generated only by predicate_ir.lower. The LLM cannot
submit executable Python or arbitrary SMT. Z3 sorts are assigned by
formal_verify._build_symbolic_context; the concrete evaluator consumes the
same lowered AST. Eq operands must have compatible sorts; Le is numeric;
logical operators consume Boolean operands. Typed constructors and lowering
establish those invariants for the supported fragment.

## Example

    Allow(wire_transfer)
    StepUp(wire_transfer,300)
    HumanApproval([wire_transfer],false)

    permit = tool in explicit_grants
             AND (tool != wire_transfer OR
                  (step_exists AND 0 <= age AND age <= 300))
             AND (tool != wire_transfer OR approved)

The solver checks grant reachability, contradictions and joint unsatisfiability.
It can also produce satisfying assignments to permit or NOT permit.
The interactive authoring server converts these witnesses to synthetic cases,
cross-checks them against predicate_ir.decision, and asks the author to
classify their intended outcomes. This is a bounded review, not an exhaustive
proof of free-text intent, dispatch behavior or arbitrary temporal properties.

## Partly understood sentences

The registry-driven compiler (`chatbot/adapter/generic.py`) turns a sentence into
a rule only if every word is accounted for: by the operation name, a typed
condition, the effect (allow, deny, require) or a short list of neutral words.
Otherwise the sentence is not compiled and the question names the leftover words.

| Sentence | Result |
|---|---|
| `Wire transfers are permitted only for amounts below 5,000.` | compiled |
| `Wire transfers below 5,000 are permitted.` | question: `below`, `5,000` |
| `Wire transfers are allowed unless amount > 5000.` | question: `unless` |
