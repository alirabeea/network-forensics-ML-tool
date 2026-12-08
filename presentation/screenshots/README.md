# Screenshot collection for the CS 565 presentation

These 1920 × 1080 PNGs come from the live Streamlit app. Chromium rasterized the actual presentation panels. The light theme fits the professor's white slide template, and the dark screenshots show the alternate style. Keep the professor's required slide titles, formatting, and order. Place the screenshots as exhibits within those slides.

## Suggested 8–9 minute sequence

| Time | Required slide or allowed continuation | Screenshot | What to explain |
|---|---|---|---|
| 0:00–0:30 | Project Title | [Project title](cs565-title-light.png) | Introduce the research question and both presenters. |
| 0:30–1:20 | Design Description | [Capture pipeline](cs565-design-light.png) | Follow a packet capture from upload to a reviewable flow. Point out the optional independent signature branch. |
| 1:20–2:10 | Design Description - Part 2 | [Experimental methodology](cs565-methodology-light.png) | Explain five development folds, the 80/20 holdout, and the later grouped checks. Use [dataset preparation](cs565-data-light.png) if the class asks about row counts. |
| 2:10–2:55 | Tests | [Verification](cs565-tests-light.png) | Contrast the deterministic parsing and workflow checks with labeled detection experiments. |
| 2:55–3:50 | Experimental Results | [Grouped CIC model comparison](cs565-performance-cic-grouped-light.png) | Read accuracy, precision, recall, and F1 for the same held-out rows. |
| 3:50–5:10 | Experimental Results | [Learning curves](cs565-learning-balanced_accuracy-light.png) | Explain how cutoff recalibration changed the apparent cost of greater training size. Point to the full-size frozen and recalibrated HGB results. |
| 5:10–6:30 | Experimental Results | [False positives](cs565-false-positives-light.png) | Explain why 98.73% F1 did not make the 98.09% benign alert rate acceptable. Keep this cohort labeled as a diagnostic. |
| 6:30–7:00 | Experimental Results | [Ensemble evolution](cs565-evolution-light.png) | Show why the release was retained. Use the set6 case only as an optional illustration of vote disagreement. |
| 7:00–7:45 | Goals | Add exact approved goal lines | Use `COMPLETE -` or `INCOMPLETE -` followed by the exact approved wording. The approved source text is required. |
| 7:45–8:40 | Incomplete Goals and Possible Improvements | [Limitations](cs565-limits-light.png) | Name the remaining limits tied to the exact goals. Close with the value of manual comparison to packet and external evidence. |

Focus the spoken analysis on the false-alert burden and the fixed-versus-recalibrated learning curve. [Two findings](cs565-findings-light.png) combines those takeaways if the recording runs long. Use the [approved-goals reference](../../docs/APPROVED_GOALS_REFERENCE.md) and the original submitted proposal for the Goals slide.

## Additional panels

- Research and design: [Overview](cs565-overview-light.png), [Dataset coverage](cs565-data-mix-light.png), [Model roles](cs565-models-light.png), [Deployed vote](cs565-deployment-light.png)
- Comparisons: [Standard CIC](cs565-performance-cic-standard-light.png), [Expanded CIC comparison](cs565-performance-cic-expanded-light.png), [Raw 80/20](cs565-performance-raw-80-light.png), [Verified IoT](cs565-performance-iot-verified-light.png), [Reserved adaptive comparison](cs565-performance-adaptive-reserved-light.png)
- Error analyses: [Confusion counts](cs565-confusion-adaptive-reserved-light.png), [Class-normalized matrix](cs565-confusion-adaptive-reserved-normalized-light.png), [Generalization](cs565-generalization-light.png), [Ranked behavior support](cs565-attacks-behaviors-light.png), [Flow length](cs565-attacks-lengths-light.png), [Protocols and FTP](cs565-attacks-protocols-light.png)
- Search and runtime: [Logistic regularization](cs565-tuning-lr-light.png), [Forest trees](cs565-tuning-forest-light.png), [Forest depth](cs565-tuning-depth-light.png), [HGB learning rate](cs565-tuning-boost-light.png), [HGB leaves](cs565-tuning-leaves-light.png), [Adaptive cutoff](cs565-tuning-adaptive-light.png), [Efficiency](cs565-efficiency-light.png)
- Replays and audit: [set6](cs565-cases-set6-light.png), [Slammer](cs565-cases-slammer-light.png), [CIC Monday and Tuesday](cs565-cases-cic-light.png), [HTTP and DNS](cs565-cases-controls-light.png), [Reserved captures](cs565-cases-iot-light.png), [Invalidated data](cs565-integrity-light.png)
- Dark theme: [Overview](cs565-overview-dark.png), [Reserved model comparison](cs565-performance-adaptive-reserved-dark.png)

## Capture your own

Open **Model Performance → Presentation Mode**, select a panel, and choose Light or Dark. Use **Download PNG** or **Download SVG** beneath the exhibit. A manual screenshot can crop to the exhibit itself. Filters and data download controls sit outside the exhibit. Model and protocol provenance is available in each JSON or CSV export.

With Streamlit running and optional Playwright Chromium installed, rebuild the exported collection with:

```bash
.venv/bin/python scripts/capture_research.py --url http://127.0.0.1:8501
```
