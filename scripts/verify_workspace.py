"""Browser acceptance checks using genuine captures and an optional Suricata invocation log."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def nav(page, name):
    sidebar = page.get_by_test_id("stSidebar")
    expand = page.get_by_role("button", name="Expand sidebar")
    if expand.is_visible():
        expand.click()
    sidebar.get_by_role("button", name=name, exact=True).click()
    if expand.is_hidden() and page.viewport_size["width"] <= 768:
        collapse = page.get_by_role("button", name="Collapse sidebar")
        if collapse.is_visible():
            collapse.click()


def heading(page, name):
    expect(page.get_by_role("heading", name=name, exact=True)).to_be_visible(timeout=120000)


def upload(page, path):
    page.locator("input[type=file]").set_input_files(str(path))
    expect(page.get_by_text("Ready to scan", exact=False)).to_be_visible(timeout=30000)


def idle(page):
    expect(page.get_by_test_id("stException")).to_have_count(0)
    expect(page.get_by_role("button", name="Stop", exact=True)).to_have_count(0, timeout=120000)


def save(page, folder, name, *, anchor=None):
    idle(page)
    if anchor is None:
        page.get_by_test_id("stMain").evaluate("element => element.scrollTop = 0")
    else:
        anchor.evaluate("""element => {
            element.scrollIntoView({block: 'start'});
            document.querySelector('[data-testid="stMain"]').scrollTop -= 70;
        }""")
    page.screenshot(path=folder / f"{name}.png", animations="disabled")


def download(page, label):
    with page.expect_download() as event:
        page.get_by_role("button", name=label, exact=True).click()
    return event.value.path().read_bytes()


def scan(page, name, mode):
    page.get_by_role("button", name=f"Start {mode} Scan").click()
    heading(page, name)
    idle(page)


def summary(page, name):
    nav(page, "Reports")
    heading(page, name)
    return json.loads(download(page, "Download scan summary"))


def read_calls(path):
    return path.read_text().splitlines() if path and path.exists() else []


def main(args):
    args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000}, accept_downloads=True,
                                reduced_motion="reduce", permissions=["clipboard-read", "clipboard-write"])
        page.goto(args.url)
        heading(page, "Scan network traffic")
        signature = page.get_by_role("switch", name="Check known threat signatures")
        expect(page.get_by_role("button", name="Start ML-Only Scan")).to_be_disabled()
        expect(signature).not_to_be_checked()
        signature.press("Space")
        hybrid = page.get_by_role("button", name="Start Comprehensive Scan")
        expect(hybrid).to_be_disabled(timeout=120000)
        expect(page.get_by_role("switch", name="Check known threat signatures")).to_be_checked()
        upload(page, args.capture)
        save(page, args.output, "scan")
        before_calls = read_calls(args.engine_log)
        scan(page, args.capture.name, "Comprehensive")
        expect(page.get_by_text("Suricata signature check completed.")).to_be_visible()
        if args.engine_log:
            assert sum(" -r " in entry for entry in read_calls(args.engine_log)[len(before_calls):]) == 1
        expect(page.get_by_test_id("stDataFrame").locator("canvas").first).to_be_visible(timeout=30000)
        save(page, args.output, "results")
        page.get_by_role("button", name="Open finding").click()
        heading(page, "Investigate")
        expect(page.get_by_text("Wireshark display filter", exact=True)).to_be_visible()
        filter_code = page.get_by_test_id("stCode").filter(has_text="frame.time_epoch")
        expect(filter_code).to_be_visible(timeout=30000)
        filter_code.hover()
        filter_code.get_by_role("button").first.click()
        assert "frame.time_epoch" in page.evaluate("navigator.clipboard.readText()")
        assert download(page, "Export selected finding").count(b"finding") >= 1
        save(page, args.output, "investigate")
        hybrid_summary = summary(page, args.capture.name)
        assert hybrid_summary["scan_mode"] == "Hybrid" and hybrid_summary["signature_only"] > 0
        assert json.loads(download(page, "Download signature evidence"))["alerts"]
        assert b"Hybrid" in download(page, "Download forensic report")
        save(page, args.output, "reports")

        nav(page, "Scan")
        heading(page, "Scan network traffic")
        tracker = read_calls(args.engine_log)
        page.get_by_role("switch", name="Check known threat signatures").press("Space")
        nav(page, "Reports")
        assert json.loads(download(page, "Download scan summary")) == hybrid_summary
        nav(page, "Scan")
        expect(page.get_by_role("switch", name="Check known threat signatures")).not_to_be_checked()
        scan(page, args.capture.name, "ML-Only")
        expect(page.get_by_text("Suricata was disabled.", exact=False)).to_be_visible()
        expect(page.get_by_text("Compare with the previous scan of this capture")).to_be_visible()
        save(page, args.output, "results-ml-only")
        ml_summary = summary(page, args.capture.name)
        ml_only_calls = len(read_calls(args.engine_log)) - len(tracker)
        assert ml_only_calls == 0, "A Suricata process was invoked during ML-only workflow"
        assert ml_summary["scan_mode"] == "ML-only" and ml_summary["signatures"]["status"] == "disabled"
        assert ml_summary["signature_alerts"] == ml_summary["signature_only"] == ml_summary["both"] == 0
        assert ml_summary["flagged_flows"] == ml_summary["ml_flagged_flows"]
        for key in ("capture_sha256", "threshold", "ml_assessed_flows", "ml_flagged_flows"):
            assert ml_summary[key] == hybrid_summary[key]
        for key, info in ml_summary["models"].items():
            assert info["suspicious"] == hybrid_summary["models"][key]["suspicious"]
        assert b"Signature detection was not performed" in download(page, "Download forensic report")
        expect(page.get_by_role("button", name="Download signature evidence")).to_have_count(0)

        nav(page, "Scan")
        page.get_by_role("switch", name="Check known threat signatures").press("Space")
        scan(page, args.capture.name, "Comprehensive")
        again = summary(page, args.capture.name)
        assert again["signature_alerts"] == hybrid_summary["signature_alerts"]
        if args.second:
            nav(page, "Scan")
            upload(page, args.second)
            scan(page, args.second.name, "Comprehensive")
            second = summary(page, args.second.name)
            assert second["capture_sha256"] != hybrid_summary["capture_sha256"]
            assert second["signature_alerts"] > 0
            print("Second capture:", second["flows"], "flows,", second["signature_alerts"], "alerts")

        if args.failure_flag:
            args.failure_flag.touch()
            try:
                nav(page, "Scan")
                path = args.second or args.capture
                scan(page, path.name, "Comprehensive")
                expect(page.get_by_text("Signature detection failed", exact=True)).to_be_visible()
                failed = summary(page, path.name)
                assert failed["signatures"]["status"] == "failed" and not failed["signature_alerts"]
            finally:
                args.failure_flag.unlink(missing_ok=True)

        nav(page, "Scan")
        page.locator("input[type=file]").set_input_files({
            "name": "invalid.pcap", "mimeType": "application/octet-stream", "buffer": b"invalid packet capture",
        })
        expect(page.get_by_text("Unrecognized capture header", exact=False)).to_be_visible()
        expect(page.get_by_role("button", name="Start Comprehensive Scan")).to_be_disabled()
        page.get_by_role("button", name="Remove capture").click()
        expect(page.get_by_text("Unrecognized capture header", exact=False)).to_have_count(0)
        page.get_by_text("Advanced Settings", exact=True).click()
        expect(page.get_by_role("button", name="Restore Recommended Defaults")).to_be_visible()
        page.get_by_text("Manual model comparison", exact=True).click()
        page.get_by_role("button", name="Restore Recommended Defaults").click()
        expect(page.get_by_role("radio", name="Recommended automatic ensemble")).to_be_checked()
        expect(page.get_by_role("switch", name="Check known threat signatures")).not_to_be_checked()
        nav(page, "Model Performance")
        heading(page, "Model Performance")
        expect(page.locator(".js-plotly-plot:visible").first).to_be_visible(timeout=30000)
        save(page, args.output, "model-performance")
        for section in ("Model Comparison", "Confusion Matrices", "Detection Curves", "Attack Performance",
                        "Training and Generalization", "Efficiency and Explainability", "Dataset Analysis"):
            page.get_by_text(section, exact=True).first.click()
            expect(page.get_by_role("radio", name=section, exact=True)).to_be_checked()
            idle(page)
        page.get_by_text("Hyperparameter Optimization", exact=True).first.click()
        y = page.get_by_role("combobox", name="Y-axis metric")
        expect(y).to_be_visible(timeout=30000)
        expect(page.locator(".js-plotly-plot:visible .ytitle").first).to_have_text("F1-score", timeout=30000)
        save(page, args.output, "hyperparameter-optimization",
             anchor=page.get_by_text("Optimization view", exact=True))
        y.click()
        page.get_by_role("option", name="Recall", exact=True).click()
        graph = json.loads(download(page, "Download X–Y graph data"))
        assert graph and "Metric" in graph[0]
        nav(page, "Reports")
        page.get_by_text("Evaluation reports", exact=True).click()
        assert download(page, "Download research paper").startswith(b"%PDF")
        page.get_by_text("Optimization results", exact=True).click()
        assert json.loads(download(page, "Download optimization trials"))["trials"]
        page.get_by_text("Research figures", exact=True).click()
        assert download(page, "Download grouped confusion").startswith(b"\x89PNG")
        nav(page, "Results")
        heading(page, (args.second or args.capture).name)

        for width in (1920, 1440, 1280, 1024, 768, 390):
            viewport = browser.new_page(viewport={"width": width, "height": 900}, reduced_motion="reduce")
            viewport.goto(args.url)
            heading(viewport, "Scan network traffic")
            expect(viewport.get_by_role("button", name="Start ML-Only Scan")).to_be_disabled(timeout=120000)
            assert viewport.get_by_test_id("stMain").evaluate("el => el.scrollWidth <= el.clientWidth + 1"), width
            if width == 390:
                save(viewport, args.output, "scan-mobile")
                nav(viewport, "Model Performance")
                heading(viewport, "Model Performance")
                expect(viewport.locator(".js-plotly-plot:visible").first).to_be_visible(timeout=30000)
                save(viewport, args.output, "performance-mobile")
                assert viewport.get_by_test_id("stMain").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
            viewport.close()
        for item in (hybrid_summary, ml_summary):
            print(item["filename"], item["scan_mode"], {key: item[key] for key in (
                "ml_flagged_flows", "signature_only", "both", "unmatched", "flagged_flows", "signature_alerts")})
        print("Suricata calls between switching off and downloading ML-only summary:", ml_only_calls
              if args.engine_log else "instrumentation not configured")
        print("Verified navigation, scan modes, download contents, model and trial exploration, and six viewport widths.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8501")
    parser.add_argument("--capture", type=Path, required=True, help="Capture known to produce a signature-only finding")
    parser.add_argument("--second", type=Path)
    parser.add_argument("--output", type=Path, default=Path(".runtime/workspace-browser"))
    parser.add_argument("--engine-log", type=Path, help="Read-only invocation log from an instrumented engine wrapper")
    parser.add_argument("--failure-flag", type=Path, help="Optional marker file understood by the test engine wrapper")
    main(parser.parse_args())
