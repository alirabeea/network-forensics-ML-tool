"""Exercise and optionally record the local Streamlit application in Chromium."""

import argparse
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def navigate(page, name):
    page.get_by_role("button", name=name, exact=True).click()


def option(page, label, name):
    widget = page.get_by_role("combobox", name=label)
    widget.click()
    page.get_by_role("option", name=name).click()
    expect(widget).to_have_value(name)


def upload(page, capture):
    page.locator("input[type=file]").set_input_files(str(capture.resolve()), timeout=60_000)
    expect(page.get_by_role("button", name="Analyze Capture")).to_be_enabled(timeout=60_000)
    page.get_by_role("button", name="Analyze Capture").click()
    expect(page.get_by_role("heading", name=capture.name, exact=True)).to_be_visible(timeout=90_000)
    expect(page.locator('[data-testid="stException"]')).to_have_count(0)


def download(page, name, directory):
    with page.expect_download() as event:
        page.get_by_role("button", name=f"Download {name}", exact=True).click()
    destination = directory / name
    event.value.save_as(destination)
    return destination


def run(url, capture, output, *, record=False, second=None):
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as staging, sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1440, "height": 1020}, device_scale_factor=1,
            accept_downloads=True, permissions=["clipboard-read", "clipboard-write"],
            record_video_dir=staging if record else None,
            record_video_size={"width": 1440, "height": 1020} if record else None,
        )
        page = context.new_page()
        page.set_default_timeout(15000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url, wait_until="domcontentloaded")
        expect(page.get_by_role("heading", name="Investigate network traffic")).to_be_visible(timeout=30_000)
        expect(page.get_by_role("button", name="Analyze Capture")).to_be_disabled()
        expect(page.get_by_role("combobox", name="Primary model")).to_have_value("Histogram Gradient Boosting · grouped · Recommended")
        page.screenshot(path=str(output / "overview.png"))
        if record:
            page.wait_for_timeout(1400)
        upload(page, capture)
        expect(page.get_by_text("Network activity and flagged flows", exact=True)).to_be_visible()
        expect(page.locator('[data-testid="stPlotlyChart"]').first).to_be_visible()
        metric = page.get_by_test_id("stMetric").filter(has_text="Suspicious").get_by_test_id("stMetricValue")
        flagged = int(metric.inner_text().replace(",", ""))
        page.screenshot(path=str(output / "dashboard.png"))
        if record:
            page.wait_for_timeout(2200)
        navigate(page, "Flow explorer")
        if flagged:
            option(page, "Prediction filter", "Suspicious in selected model")
            expect(page.get_by_text(f"{flagged:,} matching flows", exact=False)).to_be_visible()
        page.get_by_role("heading", name="Flow explorer").click()
        page.screenshot(path=str(output / "explorer.png"))
        page.get_by_role("button", name="Open flow investigation").click()
        expect(page.get_by_text("frame.time_epoch", exact=False)).to_be_visible()
        code_box = page.get_by_test_id("stCode").filter(has_text="frame.time_epoch")
        code_box.hover()
        code_box.get_by_role("button").first.click()
        assert "frame.time_epoch" in page.evaluate("navigator.clipboard.readText()")
        page.screenshot(path=str(output / "inspection.png"))
        if record:
            page.wait_for_timeout(3300)
        navigate(page, "Export and reports")
        report = download(page, "report.html", output)
        assert capture.name in report.read_text()
        summary = json.loads(download(page, "summary.json", output).read_text())
        assert summary["filename"] == capture.name and summary["model"] == "hist_gradient_boosting"
        classify = download(page, "classified_flows.csv", output)
        assert "model_score" in classify.read_text().splitlines()[0]
        if record:
            page.wait_for_timeout(1300)
        navigate(page, "Model performance")
        expect(page.get_by_text("Held-out confusion matrix", exact=True)).to_be_visible()
        expect(page.get_by_text("The historical Tuesday sample included 14 paired", exact=False)).to_be_visible()
        page.screenshot(path=str(output / "performance.png"))
        if record:
            page.wait_for_timeout(1500)
        if second:
            navigate(page, "Overview")
            option(page, "Primary model", "Random Forest · grouped")
            expect(page.get_by_role("button", name="Histogram Gradient Boosting · grouped", exact=True)).to_be_visible()
            for count, name in enumerate(("Logistic Regression · grouped", "Histogram Gradient Boosting · grouped"), 2):
                button = page.get_by_role("button", name=name, exact=True)
                button.click()
                expect(button).to_have_attribute("aria-pressed", "true")
                expect(page.get_by_text(re.compile(rf"{count} selected · \d+ compatible models"))).to_be_visible()
            option(page, "Operating point", "Lower false positives")
            upload(page, second)
            expect(page.get_by_role("heading", name=capture.name, exact=True)).to_have_count(0)
            expect(page.get_by_text("Model comparison", exact=True)).to_be_visible()
            result_group = page.get_by_test_id("stButtonGroup").filter(has_text="Result model")
            result_model = result_group.get_by_text("Logistic Regression · grouped", exact=True)
            result_model.click()
            expect(page.get_by_text("Logistic Regression · grouped · Threshold", exact=False)).to_be_visible()
            navigate(page, "Export and reports")
            compare = json.loads(download(page, "comparison_summary.json", output).read_text())
            assert len(compare["models"]) == 3
            assert all(m["filename"] == second.name and m["threshold_profile"] == "Lower false positives"
                       for m in compare["models"].values())
            assert "grouped/random_forest score" in download(page, "model_comparison.csv", output).read_text().splitlines()[0]
            active = json.loads(download(page, "summary.json", output).read_text())
            assert active["model"] == "logistic_regression" and active["filename"] == second.name
            navigate(page, "Flow explorer")
            option(page, "Prediction filter", "Model disagreement")
            expect(page.get_by_text("matching flows", exact=False).or_(
                page.get_by_text("No matching flows", exact=False))).to_be_visible()
            navigate(page, "Overview")
            expect(page.get_by_role("button", name="Open analysis")).to_have_count(2)
            page.locator("input[type=file]").set_input_files({
                "name": "invalid.pcap", "mimeType": "application/octet-stream", "buffer": b"invalid capture",
            })
            page.get_by_role("button", name="Analyze Capture").click()
            expect(page.get_by_text("Unrecognized capture header", exact=False)).to_be_visible()
            page.locator("input[type=file]").set_input_files({
                "name": "unsupported.pcap", "mimeType": "application/octet-stream",
                # Classic PCAP v2.4, LINKTYPE_USER0, one complete packet.
                "buffer": bytes.fromhex("d4c3b2a1020004000000000000000000ffff0000930000000100000000000000010000000100000000"),
            })
            page.get_by_role("button", name="Analyze Capture").click()
            expect(page.get_by_text("No supported TCP/UDP flows", exact=False)).to_be_visible()
            expect(page.get_by_text("Link type 147", exact=False)).to_be_visible()
            expect(page.get_by_role("button", name="Open analysis")).to_have_count(2)
            narrow = browser.new_page(viewport={"width": 430, "height": 920}, is_mobile=True)
            narrow.goto(url, wait_until="domcontentloaded")
            expect(narrow.get_by_role("heading", name="Investigate network traffic")).to_be_visible(timeout=30_000)
            assert narrow.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 2")
            model_bounds = narrow.get_by_role("combobox", name="Primary model").bounding_box()
            assert model_bounds and model_bounds["width"] >= 300
            narrow.screenshot(path=str(output / "mobile.png"))
            narrow.close()
        assert errors == [], errors
        context.close()
        if record:
            page.video.save_as(output / "demo.webm")
        browser.close()
    print(f"Verified upload, analysis, flow filtering, inspection, clipboard, benchmark, and exports for {capture.name}.")
    if second:
        print(f"Verified independent upload of {second.name}, model switching, comparison exports, isolation, error states, and mobile layout.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8501")
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--second", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    run(args.url, args.capture, args.output, record=args.record, second=args.second)


if __name__ == "__main__":
    main()
