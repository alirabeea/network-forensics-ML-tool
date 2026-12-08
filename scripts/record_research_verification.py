"""Publish aggregate verification from finished Pytest and browser receipts."""

import argparse
from collections import Counter
from datetime import UTC, datetime
import json
from pathlib import Path
from xml.etree import ElementTree

from network_forensics.data.cicids import write_json


def publish(pytest_xml, browser_json, destination, panel_json=None):
    root=ElementTree.parse(pytest_xml).getroot()
    suite=root if root.tag=="testsuite" else root.find("testsuite")
    counts={key:int(suite.attrib.get(key,0)) for key in ("tests","failures","skipped","errors")}
    counts["passed"]=counts["tests"]-counts["skipped"]-counts["failures"]-counts["errors"]
    workflow=json.loads(browser_json.read_text())
    if (not counts["passed"] or counts["failures"] or counts["errors"]
            or len(workflow["viewports"])!=6
            or any(check["status"]!="Pass" for check in workflow["checks"])):
        raise ValueError("The receipts do not establish a successful configured verification.")
    categories=Counter(case.attrib["classname"].split(".")[-1].removeprefix("test_").replace("_"," ").title()
                       for case in suite.findall("testcase")
                       if not any(case.find(tag) is not None for tag in ("failure","error","skipped")))
    report={"schema":1,"recorded_utc":datetime.now(UTC).isoformat(),"pytest":counts,
            "automated_test_categories":dict(sorted(categories.items())),"workflow":workflow}
    if panel_json:
        panels=json.loads(panel_json.read_text())
        if panels["png_exports"]<1 or (panels["image_width"],panels["image_height"])!=(1920,1080):
            raise ValueError("The presentation receipt contains no verified 1920 × 1080 exports.")
        report["presentation"]=panels
    write_json(destination,report)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pytest_xml",type=Path)
    parser.add_argument("browser_json",type=Path)
    parser.add_argument("--panels",type=Path,help="Optional completed presentation browser receipt.")
    parser.add_argument("--output",type=Path,default=Path("reports/paper/RESEARCH_VERIFICATION.json"))
    args=parser.parse_args()
    publish(args.pytest_xml,args.browser_json,args.output,args.panels)
