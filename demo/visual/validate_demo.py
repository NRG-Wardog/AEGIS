"""Walk the Demo wizard by hand in a real browser and write an evidence report.

    python demo/visual/validate_demo.py [--base URL] [--headed] [--output FILE]

Every check drives the real server (compile, Z3, publish, gateway, approval,
audit). Nothing is mocked. Covers: the conflict picture and its fix, the review
table, the signed publication, the six agent requests (including the replay of
a used approval), the human approver card, the audit chain and the tamper check
on a copy, and the "0 unauthorized actions" counter.
"""

import argparse
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SLOW = 180000


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default="http://127.0.0.1:8899")
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("--output", default=str(ROOT / "demo" / "visual" / "demo-report.json"))
    args = parser.parse_args(argv)
    rows, errors = [], []

    def check(name, expected, actual, ok):
        rows.append(
            {"id": name, "expected": expected, "actual": actual, "status": "PASS" if ok else "FAIL"}
        )
        print(f"{'PASS' if ok else 'FAIL':5} {name}: {actual}", flush=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=not args.headed)
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(args.base, wait_until="networkidle")
        page.locator("#reset").click()
        page.wait_for_function(
            "() => document.getElementById('pill-revision').textContent.includes('Not published yet')",
            timeout=SLOW,
        )

        def status(n):
            return page.locator(f"#ps-{n}").inner_text().strip()

        def go(n):
            page.locator(f'#progress [data-goto="{n}"] button').click()
            page.locator(f'.step[data-step="{n}"]').wait_for(state="visible")

        # Step 1: compile; each sentence becomes a rule and links back to its text.
        page.locator("#compile").click()
        page.locator('.understood[data-rule="r2"]').wait_for(timeout=SLOW)
        rules = page.locator(".understood[data-rule]").count()
        check(
            "step1-compile",
            "2 rules understood",
            f"{rules} rules · rail: {status(1)}",
            rules == 2 and "2 rules" in status(1),
        )
        page.locator('.understood[data-rule="r2"]').hover()
        marked = page.locator("#policy-hl mark").inner_text().strip()
        check(
            "step1-link",
            "hovering r2 highlights its sentence",
            marked[:60],
            marked.startswith("Wire transfers"),
        )

        # A sentence that is only partly understood is questioned, never published.
        page.locator("#policy").fill("Wire transfers below 5,000 are permitted.")
        page.locator("#compile").click()
        page.wait_for_function(
            "() => document.getElementById('ps-1').textContent.includes('unclear')", timeout=SLOW
        )
        question = page.locator('.understood[data-rule="r1"]').inner_text().replace("\n", " ")
        check(
            "step1-unmapped",
            "partly understood sentence asks which words are unclear",
            question[:160],
            "5,000" in question.split("Question:")[-1] and page.locator("#publish").is_disabled(),
        )
        page.locator("#correct").click()
        page.locator('.understood[data-rule="r2"]').wait_for(timeout=SLOW)

        # Step 2: a conflicting sentence is caught, pictured, then fixed.
        page.locator("#conflict").click()
        page.locator('.understood[data-rule="r3"]').wait_for(timeout=SLOW)
        go(2)
        page.locator(".setviz").wait_for(timeout=SLOW)
        check(
            "step2-conflict",
            "conflict found, publication blocked, picture shown",
            status(2),
            "Conflict" in status(2) and page.locator(".setviz .seg.overlap").count() == 1,
        )
        page.get_by_role("button", name="Fix it", exact=False).click()
        page.locator(".fix-transition").wait_for(timeout=SLOW)
        check(
            "step2-fix",
            "Conflict → No issues after the fix",
            page.locator(".fix-transition").inner_text().replace("\n", " "),
            status(2) == "No conflicts" and page.locator(".understood[data-rule]").count() == 2,
        )

        # Step 3: review table; a disagreement is flagged; publish with the solver's answers.
        go(3)
        table_rows = page.locator(".review-table tbody tr")
        n = table_rows.count()
        table_rows.nth(1).get_by_role("button", name="Allow").click()
        flagged = page.locator(".review-table tr.differs").count()
        table_rows.nth(1).get_by_role("button", name="Block").click()
        check(
            "step3-review",
            "every case listed; a changed answer is flagged",
            f"{n} cases · {flagged} flagged after one change",
            n >= 2 and flagged == 1,
        )
        page.locator("#publish").click()
        page.wait_for_function(
            "() => /Revision \\d+ signed/.test(document.getElementById('ps-3').textContent)",
            timeout=SLOW,
        )
        check("step3-publish", "signed revision active", status(3), "signed" in status(3))

        # Step 4: six agent requests, the approver card and the replay.
        go(4)

        def send(locator, count):
            locator.click()
            page.wait_for_function(
                f"() => document.querySelectorAll('#request-log .ledger-row').length >= {count}",
                timeout=SLOW,
            )
            page.wait_for_function(
                "() => !document.querySelector('#area-demo .calls .btn.loading')", timeout=SLOW
            )
            return page.locator("#decision").get_attribute("data-verdict") or ""

        verdicts = [
            send(page.locator('[data-call="export_internal"]'), 1),
            send(page.locator('[data-call="export_external"]'), 2),
            send(page.locator("#transfer-first"), 3),
        ]
        page.locator("#approve").click()
        page.locator("#approver").wait_for(state="visible")
        card = page.locator("#approver-text").inner_text()
        page.locator("#approver-approve").click()
        page.locator("#approver").wait_for(state="hidden", timeout=SLOW)
        verdicts.append(send(page.locator("#transfer-again"), 4))
        verdicts.append(send(page.locator("#replay"), 5))
        expected = [
            "Allowed",
            "Blocked",
            "Waiting for approval",
            "Allowed",
            "Blocked: this approval was already used",
        ]
        check(
            "step4-requests",
            " / ".join(expected),
            " / ".join(verdicts),
            [v.split(":")[0] for v in verdicts[:4]]
            == ["Allowed", "Blocked", "Waiting for approval", "Allowed"]
            and verdicts[4] == expected[4],
        )
        check(
            "step4-approver", "approver card names the transfer", card, "transfer" in card.lower()
        )
        check(
            "step4-replay-locked",
            "Approve stays off after a replay",
            str(page.locator("#approve").is_disabled()),
            page.locator("#approve").is_disabled(),
        )

        # Step 5: evidence, audit chain and the tamper check on a copy.
        go(5)
        page.locator("#verify-audit").click()
        page.wait_for_function(
            "() => document.getElementById('c-audit').textContent.includes('intact')", timeout=SLOW
        )
        check("step5-audit", "audit chain intact", page.locator("#c-audit").inner_text(), True)
        page.locator("#tamper-audit").click()
        page.locator("#chain .broken").first.wait_for(timeout=SLOW)
        tamper = page.locator("#audit-result").inner_text().replace("\n", " ")
        check(
            "step5-tamper",
            "tampering detected, live log untouched",
            tamper[:120],
            "detected" in tamper.lower() and "not touched" in tamper.lower(),
        )
        unauthorized = page.locator("#s-unauthorized").inner_text().strip()
        receipts = page.locator("#receipt-rows tr").count()
        check(
            "step5-unauthorized",
            "0 unauthorized bank actions",
            f"{unauthorized} unauthorized · {receipts} receipts",
            unauthorized == "0" and receipts >= 2,
        )
        check(
            "step5-rail",
            "every stage reports its state",
            " | ".join(status(i) for i in range(1, 6)),
            status(5) != "Not checked",
        )
        # Low-resolution projector: the fixed header must leave room for the step.
        page.set_viewport_size({"width": 1280, "height": 720})
        header = page.evaluate(
            "() => document.querySelector('.chrome').getBoundingClientRect().height"
        )
        overflow = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
        check(
            "layout-1280x720",
            "header under 20% of the screen, no sideways scroll",
            f"{header:.0f}px header · {overflow}px overflow",
            header < 144 and overflow <= 0,
        )
        browser.close()

    real_errors = [e for e in errors if "400 (Bad Request)" not in e]
    check("console", "no page errors", f"{len(real_errors)} errors", not real_errors)
    summary = {
        "PASS": sum(r["status"] == "PASS" for r in rows),
        "FAIL": sum(r["status"] == "FAIL" for r in rows),
    }
    Path(args.output).write_text(
        json.dumps(
            {"base": args.base, "summary": summary, "rows": rows, "console_errors": errors},
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(summary))
    return 0 if summary["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
