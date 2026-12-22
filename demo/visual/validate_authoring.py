"""Execute the Authoring Studio in a real browser and write an evidence report.

    python demo/visual/validate_authoring.py [--base URL] [--headed]

Covers the template gallery sweep, the capability coverage dashboard and the
human review → signed publication → live gateway request flow.
"""

import argparse
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]


def wait_compiled(page, timeout=180000):
    """Wait until the Studio has finished the compile that "Use template" started.

    "Use template" re-renders the author view at once, so the previous template's
    review is still on screen until the new compile returns; while it runs the
    send button reads "Working…". Waiting for that to clear avoids confirming the
    previous template's scenarios.
    """
    page.wait_for_function(
        "() => ![...document.querySelectorAll('#authoring-root button')].some(b => b.textContent.trim() === 'Working…')",
        timeout=timeout,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://127.0.0.1:8901")
    parser.add_argument("--headless", action="store_true", default=True)
    parser.add_argument("--headed", dest="headless", action="store_false")
    parser.add_argument("--output", default=str(ROOT / "demo" / "visual" / "authoring-report.json"))
    args = parser.parse_args(argv)
    started = time.time()
    report = {
        "base": args.base,
        "templates": [],
        "coverage": {},
        "human_flow": {},
        "console_errors": [],
    }

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=args.headless)
        page = browser.new_page(viewport={"width": 1680, "height": 1200})
        page.on(
            "console",
            lambda message: report["console_errors"].append(message.text)
            if message.type == "error" and "Failed to load resource" not in message.text
            else None,
        )
        page.on(
            "pageerror", lambda error: report["console_errors"].append("pageerror: " + str(error))
        )
        page.goto(args.base, wait_until="networkidle")
        # The Authoring Studio lives in the "Studio" area of the top navigation.
        page.get_by_role("button", name="Studio", exact=True).click()
        page.wait_for_selector("#authoring-root")

        # 1. Template gallery sweep.
        page.get_by_role("button", name="Template gallery").click()
        page.wait_for_selector(".au-template")
        page.get_by_role("button", name="▶ Run all examples").click()
        page.wait_for_function(
            "() => document.querySelectorAll('.au-template .status').length >= 16", timeout=900000
        )
        for card in page.locator(".au-template").all():
            report["templates"].append(
                {
                    "id": card.get_attribute("data-template-id"),
                    "title": card.locator("h5").inner_text(),
                    "status": card.locator(".status").first.inner_text(),
                    "evidence": card.locator(".au-runline").inner_text()
                    if card.locator(".au-runline").count()
                    else "",
                }
            )
        print("templates:", [(row["id"], row["status"]) for row in report["templates"]], flush=True)

        # 2. Capability coverage.
        page.get_by_role("button", name="Capability coverage").click()
        page.wait_for_selector(".au-coverage")
        report["coverage"] = {
            "percent": page.locator(".au-percent strong").inner_text(),
            "detail": page.locator(".au-percent span").inner_text(),
            "counts": page.locator(".au-coverage-counts").inner_text().replace("\n", " · "),
            "open": page.eval_on_selector_all(
                ".au-coverage table tr",
                "els => els.map(e => [...e.children].map(c => c.textContent)).filter(r => r.length && r[r.length-1] !== 'PASS').map(r => [r[0], r[r.length-1]])",
            ),
        }
        print("coverage:", report["coverage"], flush=True)

        # 3. Real multi-turn: answer the question, observe the compiler, then rewrite.
        report["multi_turn"] = {}
        page.get_by_role("button", name="Template gallery").click()
        page.locator('[data-template-id="t-incomplete"]').get_by_role(
            "button", name="Use template"
        ).click()
        wait_compiled(page)
        page.wait_for_selector(".au-questions input")
        page.locator(".au-questions input").first.fill("Use the bank wire transfer with approval")
        page.get_by_role("button", name="Send answer").click()
        wait_compiled(page)
        page.wait_for_selector(".au-note.warn", timeout=120000)
        report["multi_turn"]["answer_sent"] = True
        report["multi_turn"]["still_open"] = page.locator(".au-questions").count() > 0
        report["multi_turn"]["offline_note"] = page.locator(".au-note.warn").first.inner_text()
        page.locator(".au-rewrite summary").first.click()
        page.locator(".au-rewrite textarea").first.fill(
            "Wire transfers are permitted only for amounts below 5,000 and after a human approves the specific request."
        )
        page.get_by_role("button", name="Recompile corrected clause").click()
        wait_compiled(page)
        page.wait_for_selector(".au-review", timeout=180000)
        report["multi_turn"]["rewrite_ready"] = True
        print("multi-turn:", report["multi_turn"], flush=True)

        # 4. V1 / V2 interpretation comparison through the real evaluator.
        report["variants"] = {}
        page.get_by_role("button", name="Template gallery").click()
        page.locator('[data-template-id="t-variants"]').get_by_role(
            "button", name="Use template"
        ).click()
        wait_compiled(page)
        page.wait_for_selector(".au-variants")
        page.get_by_role("button", name="Compare behavior of V1 / V2").click()
        page.wait_for_function(
            "() => document.querySelectorAll('.au-variant .au-note').length >= 2", timeout=120000
        )
        report["variants"]["comparison"] = page.eval_on_selector_all(
            ".au-variant .au-note", "els => els.map(e => e.textContent)"
        )
        page.locator(".au-variant").nth(1).get_by_role("button", name="Use this reading").click()
        wait_compiled(page)
        page.wait_for_selector(".au-review", timeout=180000)
        report["variants"]["chosen"] = "V2"
        print("variants:", report["variants"], flush=True)

        # 5. Human review, signed publication and real gateway requests.
        page.get_by_role("button", name="Template gallery").click()
        page.locator('[data-template-id="t-clean"]').get_by_role(
            "button", name="Use template"
        ).click()
        wait_compiled(page)
        page.wait_for_selector(".au-review")
        report["human_flow"]["scenarios"] = page.locator(".au-scenario").count()
        page.get_by_role("button", name="Confirm all SMT proposals").click()
        publish = page.locator(".au-publish").get_by_role("button", name="Publish signed revision")
        report["human_flow"]["publish_enabled"] = not publish.is_disabled()
        publish.click()
        page.wait_for_selector(".au-requests", timeout=180000)
        report["human_flow"]["publication"] = page.locator(".au-requests .hint").first.inner_text()
        page.locator(".au-requests").get_by_role("button", name="Internal export").click()
        page.wait_for_function(
            "() => document.querySelector('.au-requests table') && document.querySelector('.au-requests table').textContent.includes('ALLOW')",
            timeout=120000,
        )
        page.locator(".au-requests").get_by_role("button", name="External export").click()
        page.wait_for_function(
            "() => document.querySelector('.au-requests table').textContent.includes('DENY')",
            timeout=120000,
        )
        report["human_flow"]["requests"] = page.eval_on_selector_all(
            ".au-requests table tr", "els => els.map(e => [...e.children].map(c => c.textContent))"
        )
        page.get_by_role("button", name="Capability coverage").click()
        page.wait_for_selector(".au-coverage")
        report["human_flow"]["coverage_after_review"] = (
            page.locator(".au-percent").inner_text().replace("\n", " · ")
        )
        report["human_flow"]["human_review_row"] = page.eval_on_selector_all(
            ".au-coverage table tr",
            "els => els.map(e => [...e.children].map(c => c.textContent)).filter(r => r[0] && r[0].includes('Human scenario'))",
        )
        browser.close()

    report["duration_s"] = round(time.time() - started, 1)
    report["summary"] = {
        "templates_passed": sum(1 for row in report["templates"] if row["status"] == "PASS"),
        "templates_total": len(report["templates"]),
        "coverage_percent": report["coverage"].get("percent"),
        "console_errors": len(report["console_errors"]),
    }
    output = Path(args.output)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    markdown = [
        "# Authoring Studio browser report",
        "",
        f"Executed against `{args.base}` in {report['duration_s']} s.",
        "",
        f"**{report['summary']['templates_passed']}/{report['summary']['templates_total']} templates PASS · "
        f"coverage {report['summary']['coverage_percent']}**",
        "",
        "| Template | Status | Evidence |",
        "|---|---|---|",
    ]
    for row in report["templates"]:
        markdown.append(
            f"| {row['title']} | {row['status']} | {row['evidence'][:220].replace('|', '/')} |"
        )
    markdown += [
        "",
        "## Capability coverage",
        "",
        f"- Overall: **{report['coverage'].get('percent')}** · {report['coverage'].get('detail')}",
        f"- Counts: {report['coverage'].get('counts')}",
        f"- Not yet covered: {report['coverage'].get('open')}",
        "",
        "## Multi-turn and interpretation comparison",
        "",
        f"- Answer sent; clause still open: {report['multi_turn'].get('still_open')}",
        f"- Offline note: {report['multi_turn'].get('offline_note')}",
        f"- Rewrite resolved to a reviewable policy: {report['multi_turn'].get('rewrite_ready')}",
        f"- V1/V2 comparison: {report['variants'].get('comparison')}",
        f"- Chosen reading: {report['variants'].get('chosen')}",
        "",
        "## Human review → publication → gateway",
        "",
        f"- Scenarios reviewed: {report['human_flow'].get('scenarios')}",
        f"- Publication: {report['human_flow'].get('publication')}",
        f"- Coverage after human review: {report['human_flow'].get('coverage_after_review')}",
        f"- Human review row: {report['human_flow'].get('human_review_row')}",
        "",
    ]
    for row in report["human_flow"].get("requests", []):
        markdown.append("- " + " | ".join(row))
    if report["console_errors"]:
        markdown += ["", "## Console errors", ""] + [
            "- `" + error + "`" for error in report["console_errors"]
        ]
    (output.parent / "AUTHORING_COVERAGE.md").write_text(
        "\n".join(markdown) + "\n", encoding="utf-8"
    )
    print("report:", output, flush=True)
    return (
        0
        if (
            report["summary"]["templates_passed"] == report["summary"]["templates_total"]
            and not report["console_errors"]
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())
