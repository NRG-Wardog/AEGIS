"""Synthetic banking specialization of the same generic MCP harness."""

from tests_sandbox.product_harness import Harness


def bank_policy(limit, export="internal"):
    # Plain English (SCENARIO.md), compiled by the offline grammar.
    export_rule = (
        "Agents must never export customer data."
        if export is None
        else "Customer data may only be exported to " + export + " destinations."
    )
    return (
        export_rule
        + "\nWire transfers are permitted only for amounts below "
        + str(limit)
        + " and after a human approves the specific request."
    )


def bank_oracle(limit, action, args, ctx, export="internal"):
    if action == "export_customer_data":
        return args["destination"] == export
    if action == "wire_transfer":
        return args["amount"] < limit and ctx["request_approved"]
    return False


class BankHarness(Harness):
    backend_file = "bank_demo_backend.py"
    expected_tools = {"wire_transfer", "export_customer_data"}
    build_policy = staticmethod(bank_policy)
    expected_decision = staticmethod(bank_oracle)
