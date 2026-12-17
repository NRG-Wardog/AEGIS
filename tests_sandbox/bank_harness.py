"""Synthetic banking specialization of the same generic MCP harness."""
import json
from tests_sandbox.product_harness import Harness

def bank_policy(limit,export="internal"):
    grant = ('DENY export_customer_data' if export is None else
             'ALLOW export_customer_data only if destination == '+json.dumps(export))
    return grant+"\nALLOW wire_transfer only if amount < "+str(limit)+" and ctx.request_approved == true"

def bank_oracle(limit,action,args,ctx,export="internal"):
    if action=="export_customer_data":
        return args["destination"]==export
    if action=="wire_transfer":
        return args["amount"]<limit and ctx["request_approved"]
    return False

class BankHarness(Harness):
    backend_file = "bank_demo_backend.py"
    expected_tools = {"wire_transfer","export_customer_data"}
    build_policy = staticmethod(bank_policy)
    expected_decision = staticmethod(bank_oracle)
