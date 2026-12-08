"""Verify and optionally record the default forensic scanner in Chromium."""

import argparse
import csv
import json
import re
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def navigate(page, name):
    page.get_by_role("button", name=name, exact=True).click()


def option(page, label, name):
    field = page.get_by_role("combobox", name=label)
    field.click()
    page.get_by_role("option", name=name, exact=True).click()
    expect(field).to_have_value(name)


def upload(page, capture):
    page.locator("input[type=file]").set_input_files(str(capture.resolve()), timeout=60_000)
    filename = page.locator(".st-key-upload_panel").get_by_test_id("stText").get_by_text(capture.name, exact=True)
    expect(filename).to_be_visible(timeout=60_000)
    button = page.get_by_role("button", name=re.compile(r"^Start .* Scan$"))
    expect(button).to_be_enabled()
    button.click()
    expect(page.get_by_role("heading", name=capture.name, exact=True)).to_be_visible(timeout=120_000)
    expect(page.get_by_test_id("stException")).to_have_count(0)


def download(page, label, output):
    with page.expect_download() as event:
        page.get_by_role("button", name=label, exact=True).click()
    path = output / event.value.suggested_filename
    event.value.save_as(path)
    return path


def valid_report(page, output, filename):
    navigate(page, "Reports")
    summary = json.loads(download(page, "Download scan summary", output).read_text())
    assert summary["filename"] == filename
    assert summary["mode"] == "recommended" and summary["ensemble"]
    assert summary["flagged_flows"] == summary["ml_only"] + summary["signature_only"] + summary["both"]
    assert summary["flagged_flows"] + summary["unmatched"] == sum(
        1 for _ in csv.DictReader(download(page, "Download consolidated findings", output).read_text().splitlines())
    )
    assert filename in download(page, "Download forensic report", output).read_text()
    assert "Reading capture" in summary["stages"]
    assert "Combining findings" in summary["stages"]
    return summary


def verify_empty(page):
    uploader = page.locator("input[type=file]")
    start = page.get_by_role("button", name=re.compile(r"^Start .* Scan$"))
    uploader.set_input_files({"name": "invalid.pcap", "mimeType": "application/octet-stream", "buffer": b"invalid"})
    expect(page.get_by_text("Unrecognized capture header", exact=False)).to_be_visible()
    expect(start).to_be_disabled()
    uploader.set_input_files({
        "name": "empty.pcap", "mimeType": "application/octet-stream",
        "buffer": struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1),
    })
    expect(start).to_be_enabled()
    start.click()
    expect(page.get_by_text("Analysis failed.", exact=False)).to_be_visible(timeout=30_000)
    page.get_by_text("Technical error details", exact=True).click()
    expect(page.get_by_text("no packet records", exact=False)).to_be_visible()
    navigate(page, "Remove capture")
    expect(start).to_be_disabled()


def run(url, capture, output, *, record=False, second=None):
    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as staging, sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1440, "height": 1000}, accept_downloads=True,
            permissions=["clipboard-read", "clipboard-write"],
            record_video_dir=staging if record else None,
            record_video_size={"width": 1440, "height": 1000} if record else None,
        )
        page = context.new_page()
        page.set_default_timeout(45_000)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(url, wait_until="domcontentloaded")
        expect(page.get_by_role("heading", name="Scan network traffic")).to_be_visible(timeout=30_000)
        expect(page.get_by_text("Machine learning ready", exact=False)).to_be_visible(timeout=120_000)
        expect(page.get_by_role("radio", name="Recommended automatic ensemble")).to_be_hidden()
        page.screenshot(path=str(output / "scan.png"))
        advanced = page.get_by_text("Advanced Settings", exact=True)
        advanced.click()
        expect(page.get_by_role("radio", name="Recommended automatic ensemble")).to_be_checked()
        page.get_by_text("Manual model comparison", exact=True).click()
        expect(page.get_by_role("radio", name="Manual model comparison")).to_be_checked()
        navigate(page, "Restore Recommended Defaults")
        expect(page.get_by_role("radio", name="Recommended automatic ensemble")).to_be_checked()
        advanced.click()

        upload(page, capture)
        page.screenshot(path=str(output / "results.png"))
        page.get_by_text("Technical Details", exact=True).click()
        expect(page.get_by_text("Engine coverage and provenance", exact=True)).to_be_visible()
        if page.get_by_role("button", name="Open finding").count():
            navigate(page, "Open finding")
            expect(page.get_by_role("heading", name="Investigate", exact=True)).to_be_visible()
            code = page.get_by_test_id("stCode").filter(has_text="frame.").first
            expect(code).to_be_visible()
            code.hover()
            code.get_by_role("button").first.click()
            assert "frame." in page.evaluate("navigator.clipboard.readText()")
            page.screenshot(path=str(output / "investigate.png"))
        summary = valid_report(page, output, capture.name)
        print(f"{capture.name}: {summary['ml_flagged_flows']} ML, {summary['flagged_flows']} unique flags", flush=True)

        if second:
            navigate(page, "Scan")
            upload(page, second)
            assert valid_report(page, output, second.name)["capture_sha256"] != summary["capture_sha256"]
            navigate(page, "Scan")
            verify_empty(page)
        narrow = browser.new_page(viewport={"width": 430, "height": 920}, is_mobile=True, has_touch=True)
        narrow.goto(url, wait_until="domcontentloaded")
        expect(narrow.get_by_role("heading", name="Scan network traffic")).to_be_visible(timeout=30_000)
        assert narrow.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 2")
        narrow.screenshot(path=str(output / "mobile.png"))
        narrow.close()
        assert not errors, errors
        context.close()
        if record:
            page.video.save_as(output / "demo.webm")
        browser.close()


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
