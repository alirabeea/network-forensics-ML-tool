"""Exercise the live app and optionally record an unedited browser demonstration."""

import argparse
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def run(url, capture, output, *, record):
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as staging, sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1440, "height": 900}, device_scale_factor=1,
            accept_downloads=True, record_video_dir=staging if record else None,
            record_video_size={"width": 1440, "height": 900} if record else None,
        )
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url, wait_until="domcontentloaded")
        expect(page.get_by_role("heading", name="Machine Learning for Network Traffic Forensic Analysis")).to_be_visible(timeout=30_000)
        page.wait_for_timeout(1800 if record else 0)
        page.locator("input[type=file]").set_input_files(str(capture.resolve()), timeout=60_000)
        submit = page.get_by_role("button", name="Analyze capture")
        expect(submit).to_be_enabled(timeout=60_000)
        page.wait_for_timeout(1100 if record else 0)
        submit.click()
        expect(page.get_by_role("heading", name=capture.name)).to_be_visible(timeout=90_000)
        expect(page.get_by_role("tab", name="Flow table")).to_be_visible()
        expect(page.locator('[data-testid="stException"]')).to_have_count(0)
        page.screenshot(path=str(output / "dashboard.png"))
        page.wait_for_timeout(2500 if record else 0)
        page.get_by_role("tab", name="Inspect a flow").click()
        expect(page.get_by_text("frame.time_epoch", exact=False)).to_be_visible()
        page.screenshot(path=str(output / "inspection.png"))
        page.wait_for_timeout(3500 if record else 0)
        page.get_by_role("tab", name="Export", exact=True).click()
        with page.expect_download() as event:
            page.get_by_role("button", name="report.html").click()
        event.value.save_as(output / "report.html")
        assert "Network traffic forensic analysis" in (output / "report.html").read_text()
        with page.expect_download() as event:
            page.get_by_role("button", name="summary.json").click()
        event.value.save_as(output / "summary.json")
        page.wait_for_timeout(2400 if record else 0)
        assert errors == [], errors
        context.close()
        if record:
            page.video.save_as(output / "demo.webm")
        browser.close()
    print(f"Verified upload, analysis, inspection, and exports for {capture.name}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8501")
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    run(args.url, args.capture, args.output, record=args.record)


if __name__ == "__main__":
    main()
