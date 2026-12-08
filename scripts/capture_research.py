"""Exercise and capture the real research dashboard in Chromium."""

import argparse
import csv
from datetime import UTC, datetime
import io
import json
from pathlib import Path
import struct
import sys

from playwright.sync_api import expect, sync_playwright

from record_demo import download, navigate, upload, valid_report
from verify_performance import option

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.research_panels import PANELS, VARIANT_DEFAULTS
from app.research_workspace import OPTIONS, SECTIONS

WIDTHS = (1920, 1440, 1280, 1024, 768, 390)


def fresh(browser, url, width=1440):
    page = browser.new_page(accept_downloads=True, viewport={"width":width,"height":1000})
    page.goto(url)
    expect(page.get_by_role("heading",name="Scan network traffic")).to_be_visible()
    expect(page.get_by_role("switch",name="Check known threat signatures")).not_to_be_checked()
    return page


def workflow(browser, url, output, slammer, large):
    checked=[]
    for width in WIDTHS:
        page=fresh(browser,url,width)
        assert page.get_by_test_id("stMain").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        checked.append(width)
        page.close()
    page=fresh(browser,url)
    upload(page,slammer)
    first=valid_report(page,output,slammer.name)
    assert first["signatures"]["status"] == "disabled"
    assert first["packets"]==first["flows"]==1
    navigate(page,"Scan")
    page.get_by_role("switch",name="Check known threat signatures").press("Space")
    expect(page.get_by_role("button",name="Start Comprehensive Scan")).to_be_visible()
    upload(page,slammer)
    hybrid=valid_report(page,output,slammer.name)
    assert hybrid["signatures"]["status"]=="complete" and hybrid["signature_only"]>=1
    navigate(page,"Scan")
    page.get_by_text("Advanced Settings",exact=True).click()
    page.get_by_role("button",name="Restore Recommended Defaults").click()
    expect(page.get_by_role("switch",name="Check known threat signatures")).not_to_be_checked()
    page.locator("input[type=file]").set_input_files({"name":"invalid.pcap","mimeType":"application/octet-stream",
                                                   "buffer":b"invalid trace"})
    expect(page.get_by_text("Unrecognized capture header",exact=False)).to_be_visible()
    expect(page.get_by_role("button",name="Start ML-Only Scan")).to_be_disabled()
    upload(page,large)
    latest=valid_report(page,output,large.name)
    assert latest["packets"]==120_000 and latest["flows"]>0 and latest["signature_alerts"]==0
    page.close()
    report={
        "viewports":checked,"engine":"Chromium","verified_at":datetime.now(UTC).isoformat(),
        "large_capture":{key:latest[key] for key in ("packets","flows","analysis_seconds","capture_sha256")},
        "checks":[
            {"scenario":"Fresh session","expected":"ML-only by default","observed":"Signatures disabled","status":"Pass"},
            {"scenario":"Slammer PCAP","expected":"1 packet, 1 flow","observed":"1 packet, 1 flow","status":"Pass"},
            {"scenario":"Signature opt-in","expected":"Separate signature alert","observed":f"{hybrid['signature_only']} signature-only flow","status":"Pass"},
            {"scenario":"Malformed input","expected":"Reject before analysis","observed":"Scan blocked with error","status":"Pass"},
            {"scenario":"Large PCAP","expected":"Process 120,000 packets","observed":f"Reconstructed {latest['flows']:,} flows","status":"Pass"},
        ],
    }
    (output/"browser-workflow.json").write_text(json.dumps(report,indent=2)+"\n")
    print("Verified ML-only, opt-in, reset, invalid upload and large capture across",checked,flush=True)


def verify_sections(page):
    targets={
        "Research Overview": ("heading","Research evidence index"),
        "Datasets and Preprocessing":("heading","Training Data"),
        "Experimental Methodology":("img","Experimental methodology"),
        "Models and Architecture":("img","Design Description"),
        "Model Performance":("text","Actual class distribution"),
        "Hyperparameter Optimization":("radio","Hyperparameter X–Y"),
        "Training Size and Learning Curves":("combobox","Learning curve metric"),
        "Ensemble Evolution":("heading","Adaptive ensemble research"),
        "Generalization and Independent Evaluation":("combobox","Evaluation dataset and protocol"),
        "Attack and Protocol Performance":("dataframe",None),
        "Real PCAP Case Studies":("img","set6.pcap"),
        "Efficiency and Runtime":("heading","Deployed vote weights"),
        "Tests and Verification":("img","Tests"),
        "Dataset Integrity":("img","Dataset integrity"),
        "Research Findings":("img","Two findings worth presenting"),
        "Limitations and Future Work":("img","Incomplete Goals and Possible Improvements"),
    }
    for section in SECTIONS:
        option(page,"Research section",section)
        role,label=targets[section]
        if role=="text":
            locator=page.get_by_text(label,exact=True)
        elif role=="dataframe":
            locator=page.get_by_test_id("stDataFrame")
        elif role=="combobox" and label=="Evaluation dataset and protocol":
            expect(page.get_by_text("Evaluation Details",exact=True)).to_be_visible()
            continue
        else:
            locator=page.get_by_role(role,name=label,exact=True)
        expect(locator.first).to_be_visible()
        expect(page.get_by_test_id("stException")).to_have_count(0)
    print(f"Verified {len(SECTIONS)} research sections",flush=True)


def capture(page, folder, key, variant=None, *, theme="Light", normalized=False):
    label=PANELS[key]
    option(page,"Presentation panel",label)
    expect(page.get_by_role("radio",name=theme,exact=True)).to_be_visible()
    if not page.get_by_role("radio",name=theme,exact=True).is_checked():
        page.get_by_text(theme,exact=True).click()
        expect(page.get_by_role("radio",name=theme,exact=True)).to_be_checked()
    if key in OPTIONS:
        control,values=OPTIONS[key]
        variant=variant or VARIANT_DEFAULTS[key]
        option(page,control,values[variant])
    if key=="confusion":
        knob=page.get_by_role("checkbox",name="Normalize by actual class")
        if knob.is_checked()!=normalized:
            page.get_by_text("Normalize by actual class",exact=True).click()
    suffix=f"-{variant}" if variant else ""
    suffix+="-normalized" if normalized else ""
    stem=f"cs565-{key}{suffix}-{theme.lower()}"
    iframe=page.frame_locator("iframe").last
    expect(iframe.locator(f'figure[data-export-name="{stem}"]')).to_be_visible(timeout=20_000)
    svg=iframe.locator("#exhibit")
    expect(svg).to_be_visible(timeout=20_000)
    expect(page.get_by_test_id("stException")).to_have_count(0)
    assert svg.evaluate("el => document.documentElement.scrollWidth <= innerWidth + 1")
    geometry=svg.evaluate("""el => [...el.querySelectorAll('text')].map(node => {
        const r=node.getBBox();return {text:node.textContent,x:r.x,y:r.y,w:r.width,h:r.height};})""")
    overflow=[node for node in geometry if node["x"]<57 or node["x"]+node["w"]>1863 or node["y"]+node["h"]>1052]
    if overflow:
        raise AssertionError(f"{key} {variant} overflowing text: {overflow}")
    collisions=[]
    for i,a in enumerate(geometry):
        for b in geometry[i+1:]:
            dx=min(a["x"]+a["w"],b["x"]+b["w"])-max(a["x"],b["x"])
            dy=min(a["y"]+a["h"],b["y"]+b["h"])-max(a["y"],b["y"])
            if dx>8 and dy>9:
                collisions.append((a["text"],b["text"]))
    if collisions:
        raise AssertionError(f"{key} {variant} overlapping labels: {collisions}")
    png=iframe.get_by_role("button",name="Download PNG",exact=True)
    expect(png).to_be_enabled(timeout=20_000)
    with page.expect_download() as event:
        png.click()
    picture=event.value
    assert picture.suggested_filename==stem+".png",picture.suggested_filename
    path=folder/picture.suggested_filename
    picture.save_as(path)
    header=path.read_bytes()[:24]
    assert header[:8]==b"\x89PNG\r\n\x1a\n" and struct.unpack(">II",header[16:24])==(1920,1080)
    print(path.name,flush=True)
    return stem


def presentation(browser,url,folder):
    page=fresh(browser,url)
    errors=[]
    page.on("pageerror",lambda error:errors.append(str(error)))
    navigate(page,"Model Performance")
    verify_sections(page)
    page.get_by_role("switch",name="Presentation Mode").press("Space")
    expect(page.get_by_role("heading",name="Presentation Mode")).to_be_visible()
    rendered=[capture(page,folder,key) for key in PANELS]
    for key in ("performance","tuning","cases","attacks"):
        for variant in OPTIONS[key][1]:
            if variant!=VARIANT_DEFAULTS[key]:
                rendered.append(capture(page,folder,key,variant))
    rendered.extend([
        capture(page,folder,"confusion",normalized=True),
        capture(page,folder,"overview",theme="Dark"),
        capture(page,folder,"performance","adaptive-reserved",theme="Dark"),
    ])
    with page.expect_download() as event:
        page.frame_locator("iframe").last.get_by_role("button",name="Download SVG").click()
    assert "<svg" in Path(event.value.path()).read_text()
    temporary=Path(".runtime/research-browser")
    temporary.mkdir(parents=True,exist_ok=True)
    payload=json.loads(download(page,"Download panel JSON",temporary).read_text())
    assert payload["variant"]=="adaptive-reserved"
    assert payload["rows"][0]["tp"]==57_685 and payload["rows"][1]["fn"]==5
    rows=list(csv.DictReader(io.StringIO(download(page,"Download panel CSV",temporary).read_text())))
    assert rows[1]["fn"]=="5" and rows[1]["cohort_id"]=="adaptive-reserved"
    assert not errors,errors
    for width in (1024,768,390):
        page.set_viewport_size({"width":width,"height":890})
        svg=page.frame_locator("iframe").last.locator("#exhibit")
        expect(svg).to_be_visible()
        assert svg.evaluate("node => document.documentElement.scrollWidth <= innerWidth + 1")
    receipt={"research_sections":len(SECTIONS),"png_exports":len(rendered),"image_width":1920,
             "image_height":1080,"formats":["PNG","SVG","CSV","JSON"],"themes":["Light","Dark"],
             "narrow_widths":[1024,768,390],"browser":"Chromium"}
    (temporary/"presentation-workflow.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print("Verified both themes, downloadable PNG/SVG/CSV/JSON, SVG geometry and narrow panel sizes",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url",default="http://127.0.0.1:8501")
    parser.add_argument("--output",type=Path,default=Path("presentation/screenshots"))
    parser.add_argument("--workflow",action="store_true")
    parser.add_argument("--slammer",type=Path)
    parser.add_argument("--large",type=Path)
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch()
        if args.workflow:
            if not (args.slammer and args.large):
                parser.error("--workflow requires --slammer and --large captures")
            workflow(browser,args.url,args.output,args.slammer,args.large)
        else:
            presentation(browser,args.url,args.output)
        browser.close()


if __name__=="__main__":
    main()
