"""Execute every playground example in a real browser and write a coverage matrix.

    python demo/visual/validate_playground.py [--base URL] [--headless] [--only id,id]

The browser talks to the running AEGIS dashboard; every PASS/FAIL is the status
the real backend produced for that example, not a value computed here.
"""

import argparse
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASE = "http://127.0.0.1:8901"


def text_of(locator):
    try:
        return locator.inner_text(timeout=2000).strip()
    except Exception:  # noqa: BLE001
        return ""


def record(rows, name, expected, actual, evidence, ok):
    rows.append(
        {
            "id": name,
            "tab": "Interaction",
            "name": name,
            "expected": expected,
            "actual": actual,
            "evidence": evidence,
            "status": "PASS" if ok else "FAIL",
        }
    )
    print(f"{'PASS' if ok else 'FAIL':11} {name}: {actual[:120]}", flush=True)


def check_extras(page, rows, timeout):
    """Exercise the fix-transition, the live number line and the three modes."""
    page.get_by_role("button", name="Z3 Verification", exact=True).click()
    page.locator('[data-testid="lab-item-z-contradiction"]').click()
    card = page.locator('[data-example-id="z-contradiction"]')
    card.get_by_role("button", name="Load example").click()
    card.locator("button.run-example").click()
    card.locator(".example-result .status.PASS").first.wait_for(timeout=timeout * 1000)
    card.get_by_role("button", name="Fix conflict and re-verify").click()
    card.locator(".transition").wait_for(timeout=timeout * 1000)
    transition = text_of(card.locator(".transition"))
    record(
        rows,
        "fix-conflict-transition",
        "UNSAT → SAT after correcting the policy",
        transition,
        "browser · real /api/verify re-run",
        "UNSAT" in transition and "SAT" in transition,
    )

    page.get_by_role("button", name="Z3 Verification", exact=True).click()
    page.locator('[data-testid="lab-item-z-boundary"]').click()
    card = page.locator('[data-example-id="z-boundary"]')
    card.get_by_role("button", name="Load example").click()
    card.locator("button.run-example").click()
    card.locator(".example-result .status.PASS").first.wait_for(timeout=timeout * 1000)
    slider = card.locator(".probe-slider").first
    slider.evaluate(
        "el => { el.value = '5000'; el.dispatchEvent(new Event('input')); el.dispatchEvent(new Event('change')); }"
    )
    page.wait_for_function(
        "() => document.querySelector('[data-example-id=\"z-boundary\"] .probe-result').textContent.includes('DENY')",
        timeout=60000,
    )
    deny_text = text_of(card.locator(".probe-result").first)
    slider.evaluate(
        "el => { el.value = '4999'; el.dispatchEvent(new Event('input')); el.dispatchEvent(new Event('change')); }"
    )
    page.wait_for_function(
        "() => document.querySelector('[data-example-id=\"z-boundary\"] .probe-result').textContent.includes('ALLOW')",
        timeout=60000,
    )
    allow_text = text_of(card.locator(".probe-result").first)
    record(
        rows,
        "number-line-probe",
        "4,999 ALLOW · 5,000 DENY from the real evaluator",
        "4,999: " + allow_text + " · 5,000: " + deny_text,
        "browser · /api/probe against typed IR",
        "ALLOW" in allow_text and "DENY" in deny_text,
    )

    page.locator('[data-testid="lab-mode-guided"]').click()
    guided_visible = (
        page.locator("#tour-controls").is_visible() and page.locator("#tour-narration").is_visible()
    )
    page.get_by_role("button", name="Next ▶").click()
    page.locator('[data-example-id="z-contradiction"] .example-result .status.PASS').first.wait_for(
        timeout=timeout * 1000
    )
    guided_text = page.locator("#tour-narration").inner_text()
    record(
        rows,
        "guided-mode",
        "controls, narration and a step executed on Next",
        "visible" if guided_visible else "not visible",
        "browser · " + guided_text[:80],
        guided_visible,
    )

    page.locator('[data-testid="lab-mode-judge"]').click()
    page.locator("#tour-pause").wait_for(state="visible", timeout=15000)
    page.locator('[data-example-id="z-valid"] .example-result .status.PASS').first.wait_for(
        timeout=timeout * 1000
    )
    page.locator("#tour-pause").click()
    paused = page.locator("#tour-pause").inner_text().strip()
    page.locator('[data-testid="lab-mode-explore"]').click()
    record(
        rows,
        "judge-mode",
        "auto-runs the first step, pause control, restart available",
        "paused button reads " + paused,
        "browser · presentation controls",
        paused == "Resume" and page.locator("#tour-restart").count() == 1,
    )


def main(argv=None):  # noqa: C901
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=DEFAULT_BASE)
    parser.add_argument("--headless", action="store_true", default=True)
    parser.add_argument("--headed", dest="headless", action="store_false")
    parser.add_argument("--only", default="")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="skip the pre-existing Judge Demo button and hash navigation checks",
    )
    parser.add_argument(
        "--no-extras",
        action="store_true",
        help="skip the fix-transition, number-line and presentation-mode checks",
    )
    parser.add_argument("--output", default=str(ROOT / "demo" / "visual" / "coverage-report.json"))
    args = parser.parse_args(argv)
    only = {item.strip() for item in args.only.split(",") if item.strip()}
    rows, console_errors = [], []
    started = time.time()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=args.headless)
        page = browser.new_page(viewport={"width": 1600, "height": 1100})
        page.on(
            "console",
            lambda message: console_errors.append(message.text)
            if message.type == "error"
            else None,
        )
        page.on("pageerror", lambda error: console_errors.append("pageerror: " + str(error)))
        page.goto(args.base, wait_until="networkidle")
        # The playground lives in the "Lab" area of the top navigation.
        page.get_by_role("button", name="Lab", exact=True).click()
        page.wait_for_selector("#tabs .tab")
        examples = page.evaluate(
            "window.AEGIS.EXAMPLES.map(e => ({id:e.id, tab:e.tab, name:e.name, expected:e.expected, unsupported:e.unsupported || null}))"
        )
        print(f"discovered {len(examples)} examples", flush=True)

        for example in examples:
            if only and example["id"] not in only:
                continue
            if example["unsupported"]:
                rows.append(
                    {
                        **example,
                        "status": "UNSUPPORTED",
                        "actual": example["unsupported"],
                        "evidence": "Labelled in the card; no simulated result.",
                    }
                )
                print(f"UNSUPPORTED {example['id']}", flush=True)
                continue
            page.get_by_role("button", name=example["tab"], exact=True).click()
            page.locator(f'[data-testid="lab-item-{example["id"]}"]').click()
            card = page.locator(f'[data-example-id="{example["id"]}"]')
            card.wait_for(state="visible", timeout=15000)
            card.get_by_role("button", name="Load example").click()
            card.locator("button.run-example").click()
            done = card.locator(".example-result .status.PASS, .example-result .status.FAIL").first
            try:
                done.wait_for(state="visible", timeout=args.timeout * 1000)
                status = done.inner_text().strip()
            except Exception:  # noqa: BLE001
                status = "FAIL"
            head = text_of(card.locator(".result-head"))
            actual = head.split("actual:", 1)[1].strip() if "actual:" in head else head
            details = card.locator("details")
            try:
                evidence_text = (card.locator("details pre").first.text_content() or "")[
                    :220
                ].replace("\n", " ")
            except Exception:  # noqa: BLE001
                evidence_text = ""
            evidence = (
                evidence_text or "browser-executed"
            ) + f" · {details.count()} evidence block(s)"
            rows.append({**example, "status": status, "actual": actual, "evidence": evidence})
            print(f"{status:11} {example['id']}: {actual[:120]}", flush=True)

        # The pre-existing "Run Judge Demo" control must still complete.
        if not args.no_extras:
            check_extras(page, rows, args.timeout)
        if not args.no_dashboard:
            page.get_by_role("button", name="Run Judge Demo").click()
            try:
                page.wait_for_function(
                    "() => document.getElementById('agent-log').textContent.includes('HMAC audit chain verified')",
                    timeout=180000,
                )
                judge_ok = True
            except Exception:  # noqa: BLE001
                judge_ok = False
            rows.append(
                {
                    "id": "dashboard-judge-demo",
                    "tab": "Dashboard",
                    "name": "Run Judge Demo button",
                    "expected": "the pre-existing automated walkthrough completes",
                    "actual": "completed" if judge_ok else "did not complete",
                    "evidence": "browser · agent log contains the audit verification line",
                    "status": "PASS" if judge_ok else "FAIL",
                }
            )
            print(f"{'PASS' if judge_ok else 'FAIL'} dashboard-judge-demo", flush=True)

            # Hash navigation must open the Z3 contradiction example ready to run.
            page.goto(args.base + "/#z-contradiction", wait_until="networkidle")
            page.wait_for_selector(
                '[data-example-id="z-contradiction"].tour-highlight', timeout=15000
            )
            z3_tab = page.locator("#tabs .tab.on").inner_text().strip()
            ready = z3_tab == "Z3 Verification"
            rows.append(
                {
                    "id": "hash-navigation",
                    "tab": "Dashboard",
                    "name": "Deep link #z-contradiction",
                    "expected": "Z3 Verification tab, contradiction card highlighted",
                    "actual": "tab " + z3_tab + ", card highlighted",
                    "evidence": "browser · location.hash",
                    "status": "PASS" if ready else "FAIL",
                }
            )
            print(f"{'PASS' if ready else 'FAIL'} hash-navigation", flush=True)
        browser.close()

    summary = {"PASS": 0, "FAIL": 0, "UNSUPPORTED": 0}
    for row in rows:
        summary[row["status"]] = summary.get(row["status"], 0) + 1
    report = {
        "base": args.base,
        "started": started,
        "duration_s": round(time.time() - started, 1),
        "summary": summary,
        "console_errors": console_errors,
        "rows": rows,
    }
    output = Path(args.output)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown = [
        "# Playground coverage matrix",
        "",
        f"Executed in a real browser against `{args.base}` in {report['duration_s']} s.",
        "",
        f"**{summary.get('PASS', 0)} PASS · {summary.get('FAIL', 0)} FAIL · {summary.get('UNSUPPORTED', 0)} UNSUPPORTED**",
        "",
        "| Capability | Example | Expected | Actual | Evidence | Status |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        cells = [
            row["tab"],
            row["name"],
            row["expected"],
            row["actual"],
            row["evidence"],
            row["status"],
        ]
        markdown.append(
            "| "
            + " | ".join(str(cell).replace("|", "\\|").replace("\n", " ") for cell in cells)
            + " |"
        )
    if console_errors:
        markdown += ["", "## Console errors", ""] + [
            "- `" + error.replace("`", "'") + "`" for error in console_errors
        ]
    (output.parent / "COVERAGE.md").write_text("\n".join(markdown) + "\n", encoding="utf-8")
    print(json.dumps(summary), flush=True)
    print("report:", output, flush=True)
    return 1 if summary.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
