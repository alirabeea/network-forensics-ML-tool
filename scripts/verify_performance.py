"""Verify the research dashboard and default scanner in a running Chromium browser."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from record_demo import download as export_file
from record_demo import navigate, upload, valid_report, verify_empty


def download(page, label, output):
    expect(page.get_by_role("button", name=label, exact=True)).to_have_count(1)
    return export_file(page, label, output)


def option(page, label, name):
    field = page.get_by_role("combobox", name=label, exact=True)
    if field.input_value() == name:
        return
    field.evaluate("element => element.scrollIntoView({block: 'center'})")
    dropdown = page.get_by_role("listbox")
    if not dropdown.is_visible():
        field.locator("xpath=ancestor::*[@data-testid='stSelectbox']").get_by_role("button", name="Open").click()
    expect(dropdown).to_be_visible()
    choice = page.get_by_role("option", name=name, exact=True)
    if not choice.is_visible():
        field.fill(name)
    expect(choice).to_be_visible()
    choice.click()
    expect(field).to_have_value(name)
    expect(page.get_by_role("listbox")).to_have_count(0)


def screenshot(page, output, filename):
    expect(page.get_by_test_id("stException")).to_have_count(0)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    page.screenshot(path=str(output / (filename + ".png")))


RESEARCH_SECTIONS = {
    "Attack Performance": "Attack and Protocol Performance",
    "Adaptive Ensemble": "Ensemble Evolution",
    "Training and Generalization": "Generalization and Independent Evaluation",
    "Efficiency and Explainability": "Efficiency and Runtime",
    "Dataset Analysis": "Datasets and Preprocessing",
    "Training Data": "Datasets and Preprocessing",
    "Hyperparameter Optimization": "Hyperparameter Optimization",
}


def research_view(page, label):
    if label in ("Overview", "Model Comparison", "Confusion Matrices", "Detection Curves"):
        option(page, "Research section", "Model Performance")
    elif label in RESEARCH_SECTIONS:
        option(page, "Research section", RESEARCH_SECTIONS[label])
        if label not in ("Training Data", "Dataset Analysis"):
            return
    control = page.get_by_role("radio", name=label, exact=True)
    if not control.is_checked():
        page.get_by_role("radiogroup").filter(has=control).get_by_text(label, exact=True).click()
    expect(control).to_be_checked()


def show(page, label, charts=1):
    research_view(page, label)
    if charts:
        expect(page.locator(".js-plotly-plot:visible").nth(charts - 1)).to_be_visible()
    expect(page.get_by_test_id("stException")).to_have_count(0)


def verify(url, capture, second, output, extras=()):
    expect.set_options(timeout=20_000)
    report = Path(__file__).resolve().parents[1] / "reports/paper/DATASET_EXPANSION.json"
    expanded = json.loads(report.read_text())
    current = expanded["cohorts"]["expansion_fresh"]["results"]["Prior weighted ensemble"]["profiles"]["Balanced"]
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        desktop = browser.new_page(accept_downloads=True, viewport={"width": 1440, "height": 1024})
        desktop.set_default_timeout(35_000)
        errors = []
        desktop.on("pageerror", lambda error: errors.append(str(error)))
        desktop.goto(url)
        expect(desktop.get_by_role("heading", name="Scan network traffic")).to_be_visible()
        assert desktop.get_by_text("Advanced Settings", exact=True).locator("..").get_attribute("open") is None
        screenshot(desktop, output, "scan")
        signatures = desktop.get_by_role("switch", name="Check known threat signatures")
        expect(signatures).not_to_be_checked()
        expect(desktop.get_by_text("Suricata disabled.", exact=False)).to_be_visible()
        upload(desktop, capture)
        screenshot(desktop, output, "results")
        first = valid_report(desktop, output, capture.name)
        assert first["signatures"]["status"] == "disabled"
        navigate(desktop, "Model Performance")
        expect(desktop.get_by_role("heading", name="Model Performance")).to_be_visible()
        research_view(desktop, "Overview")
        expect(desktop.get_by_text("Accuracy", exact=True).first).to_be_visible()
        expect(desktop.get_by_text("Balanced accuracy", exact=True).first).to_be_visible()
        expect(desktop.get_by_text("Matthews correlation", exact=True).first).to_be_visible()
        observed = f"This model flagged {current['fp']:,} of {current['fp'] + current['tn']:,} covered benign flows"
        expect(desktop.get_by_text(observed, exact=False)).to_be_visible()
        expect(desktop.locator(".js-plotly-plot:visible").nth(2)).to_be_visible()
        screenshot(desktop, output, "overview")
        show(desktop, "Model Comparison")
        screenshot(desktop, output, "comparison")
        csv = download(desktop, "Download model comparison CSV", output).read_text()
        assert "balanced_f1" in csv.splitlines()[0]
        assert all(name in csv for name in ("Always benign", "Always malicious", "Training majority", "Stratified random"))
        option(desktop, "Comparison view", "Matthews correlation")
        expect(desktop.locator(".js-plotly-plot:visible").first).to_be_visible()
        show(desktop, "Confusion Matrices", charts=2)
        assert "Actual benign" in desktop.locator(".js-plotly-plot:visible").first.inner_text()
        assert "Predicted malicious" in desktop.locator(".js-plotly-plot:visible").first.inner_text()
        desktop.get_by_text("Row percentages", exact=True).click()
        screenshot(desktop, output, "confusion")
        show(desktop, "Detection Curves")
        screenshot(desktop, output, "precision-recall")
        option(desktop, "Detection chart", "ROC")
        screenshot(desktop, output, "roc")
        option(desktop, "Detection chart", "Score distributions")
        expect(desktop.get_by_text("Fraction of class", exact=True)).to_be_visible()
        option(desktop, "Detection chart", "Threshold tradeoffs")
        expect(desktop.get_by_text("Decision threshold", exact=True)).to_be_visible()
        screenshot(desktop, output, "thresholds")
        show(desktop, "Attack Performance", charts=2)
        screenshot(desktop, output, "attack-performance")
        show(desktop, "Adaptive Ensemble", charts=2)
        expect(desktop.get_by_text("Adaptive ensemble research", exact=True)).to_be_visible()
        screenshot(desktop, output, "adaptive-evaluation")
        adaptive = json.loads(download(desktop, "Download adaptive evaluation", output).read_text())
        assert adaptive["selected_policy"]["schema"] == 2
        show(desktop, "Hyperparameter Optimization")
        option(desktop, "Search protocol", "Grouped")
        screenshot(desktop, output, "optimization")
        option(desktop, "Optimization model", "Random Forest")
        expect(desktop.get_by_text("grouped-forest-04 · Recall", exact=False)).to_be_visible()
        option(desktop, "X-axis hyperparameter", "n_estimators")
        expect(desktop.locator(".js-plotly-plot:visible .xtitle").first).to_have_text("n_estimators")
        option(desktop, "Y-axis metric", "Recall")
        expect(desktop.locator(".js-plotly-plot:visible .ytitle").first).to_have_text("Recall")
        screenshot(desktop, output, "hyperparameter-xy")
        show(desktop, "Two-parameter heatmap")
        option(desktop, "Horizontal parameter", "n_estimators")
        expect(desktop.locator(".js-plotly-plot:visible .xtitle").first).to_have_text("n_estimators")
        option(desktop, "Vertical parameter", "max_depth")
        expect(desktop.locator(".js-plotly-plot:visible .ytitle").first).to_have_text("max_depth")
        screenshot(desktop, output, "hyperparameter-heatmap")
        cells = json.loads(download(desktop, "Download heatmap cell data", output).read_text())
        assert any(row["count"] > 0 for row in cells)
        assert any(row["count"] == 0 and row["mean"] is None for row in cells)
        desktop.get_by_text("Filter tested configurations", exact=True).click()
        parameters = desktop.get_by_role("radiogroup", name="Filter by hyperparameter")
        parameters.get_by_text("n_estimators", exact=True).click()
        filter_value = desktop.get_by_role("radiogroup", name="Filter value")
        filter_value.get_by_text("60", exact=True).click()
        expect(filter_value.get_by_role("radio", name="60", exact=True)).to_be_checked()
        expect(desktop.locator(".js-plotly-plot:visible .xtick").first).to_have_text("60")
        desktop.get_by_text("Filter tested configurations", exact=True).click()
        filtered = json.loads(download(desktop, "Download heatmap cell data", output).read_text())
        assert {row["x"] for row in filtered} == {"60"}
        show(desktop, "Validation tradeoffs")
        expect(desktop.locator(".js-plotly-plot:visible .xtitle").first).to_have_text("False-positive rate")
        show(desktop, "Parallel coordinates")
        expect(desktop.locator(".js-plotly-plot:visible .parcoords")).to_be_visible()
        show(desktop, "Training vs validation")
        show(desktop, "Search history")
        show(desktop, "Trial table", charts=0)
        expect(desktop.locator('[data-testid="stDataFrame"]:visible').first).to_be_visible()
        trials = json.loads(download(desktop, "Full trials and folds JSON", output).read_text())
        assert len(trials) > 1 and sum(row["selected"] for row in trials) == 1
        assert all(len(row["folds"]) == 5 for row in trials if row["status"] == "complete")
        research_view(desktop, "Overview")
        desktop.get_by_text("Evaluation Details", exact=True).click()
        alternate = expanded["cohorts"]["expansion_fresh_balanced"]
        label = f"{alternate['label']} · {alternate['protocol']}"
        option(desktop, "Evaluation dataset and protocol", label)
        expect(desktop.get_by_text(f"{label} · {alternate['rows']:,} labeled flows", exact=True)).to_be_visible()
        option(desktop, "Primary model", "Capture-balanced research ensemble")
        assert json.loads(download(desktop, "Download evaluation JSON", output).read_text())["rows"] == alternate["rows"]
        desktop.get_by_text("Evaluation Details", exact=True).click()
        show(desktop, "Training and Generalization")
        show(desktop, "Efficiency and Explainability")
        show(desktop, "Dataset Analysis")
        show(desktop, "Training Data")
        expect(desktop.get_by_text(f"{expanded['cic_fit']['training']:,}", exact=True).first).to_be_visible()
        option(desktop, "Learning curve metric", "False-positive rate")
        expect(desktop.locator(".js-plotly-plot:visible .ytitle").first).to_have_text("False-positive rate")
        screenshot(desktop, output, "training-learning-curves")
        sizes = json.loads(download(desktop, "Download all learning measurements", output).read_text())
        assert len(sizes) == len(expanded["learning"]) and max(row["training_rows"] for row in sizes) == expanded["cic_fit"]["training"]
        expect(desktop.get_by_role("heading", name="Size-specific threshold selection")).to_be_visible()
        measured = json.loads(download(desktop, "Download threshold recalibration measurements", output).read_text())
        assert len(measured["points"]) == 4
        show(desktop, "Files and exclusions", charts=0)
        expect(desktop.get_by_text("Quarantined Somfy 7-1.", exact=False)).to_be_visible()
        screenshot(desktop, output, "training-files")
        navigate(desktop, "Scan")
        desktop.get_by_text("Advanced Settings", exact=True).click()
        expect(desktop.get_by_role("combobox", name="Ensemble configuration")).to_have_value("Release ensemble")
        if signatures.is_checked():
            signatures.press("Space")
        expect(signatures).not_to_be_checked()
        expect(desktop.get_by_text("Suricata disabled.", exact=False)).to_be_visible()
        upload(desktop, second)
        replay = valid_report(desktop, output, second.name)
        assert replay["capture_sha256"] != first["capture_sha256"]
        assert replay["signatures"]["status"] == "disabled"
        assert replay["ensemble"]["name"] == "weighted_vote"
        assert replay["ensemble"]["threshold"] == first["ensemble"]["threshold"]
        assert replay["ml_assessed_flows"] > 0
        navigate(desktop, "Results")
        expect(desktop.get_by_role("button", name="Inspect model disagreement")).to_be_visible()
        desktop.get_by_role("button", name="Inspect model disagreement").click()
        expect(desktop.get_by_text("The score is the sum of positive vote weights.")).to_be_visible()
        screenshot(desktop, output, "disagreement")
        navigate(desktop, "Scan")
        if not desktop.get_by_role("combobox", name="Ensemble configuration").is_visible():
            desktop.get_by_text("Advanced Settings", exact=True).click()
        option(desktop, "Ensemble configuration", "Adaptive research candidate")
        upload(desktop, second)
        candidate = valid_report(desktop, output, second.name)
        assert candidate["ensemble"]["version"] == adaptive["selected_policy"]["version"]
        assert {key: value["model_sha256"] for key, value in candidate["models"].items()} == {
            key: item["sha256"] for key, item in candidate["ensemble"]["registry"].items() if item["role"] == "decision"
        }
        assert candidate["signatures"]["status"] == "disabled"
        navigate(desktop, "Scan")
        if extras:
            if not desktop.get_by_role("button", name="Restore Recommended Defaults").is_visible():
                desktop.get_by_text("Advanced Settings", exact=True).click()
            desktop.get_by_role("button", name="Restore Recommended Defaults").click()
            expect(desktop.get_by_role("combobox", name="Ensemble configuration")).to_have_value("Release ensemble")
            for path in extras:
                upload(desktop, path)
                observed = valid_report(desktop, output, path.name)
                assert observed["ensemble"]["name"] == "weighted_vote"
                assert observed["signatures"]["status"] == "disabled"
                print(path.name, observed["packets"], observed["flows"], observed["ml_flagged_flows"])
                navigate(desktop, "Scan")
        verify_empty(desktop)
        mobile = browser.new_page(viewport={"width": 430, "height": 932}, is_mobile=True, has_touch=True)
        mobile.goto(url)
        expect(mobile.get_by_role("heading", name="Scan network traffic")).to_be_visible()
        expect(mobile.get_by_text("Machine learning ready", exact=False)).to_be_visible()
        show_sidebar = mobile.get_by_role("button", name="Expand sidebar")
        if show_sidebar.is_visible():
            show_sidebar.click()
        navigate(mobile, "Model Performance")
        expect(mobile.get_by_text("Research evidence index", exact=True)).to_be_visible()
        collapse_sidebar = mobile.get_by_role("button", name="Collapse sidebar")
        if collapse_sidebar.is_visible():
            collapse_sidebar.click()
        screenshot(mobile, output, "mobile-performance")
        assert not errors, errors
        browser.close()
    print(f"Verified research sections, exports and repeated uploads using {capture.name} and {second.name}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8501")
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path(".runtime/performance-browser"))
    parser.add_argument("--extra-capture", type=Path, default=[], action="append")
    args = parser.parse_args()
    verify(args.url, args.capture, args.second, args.output, args.extra_capture)
