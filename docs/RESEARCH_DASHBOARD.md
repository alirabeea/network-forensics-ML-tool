# Research dashboard

**Model Performance** opens with a project overview and a downloadable evidence index. The 16 sections follow the project from datasets and methodology through tests, integrity, and limitations. The original comparison tables, confusion matrices, detection curves, hyperparameter charts, held-out comparisons, and training-size controls remain available under the matching research sections.

**Presentation Mode** shows an isolated 16:9 exhibit. Light and dark styles share the same evidence. Rendering and PNG generation take place in the browser using the displayed SVG at 1920 × 1080. CSV and JSON export the underlying rows and source names. The architecture diagrams use the same staged processing and independent signature path as the scanner. [Screenshot guide](../presentation/screenshots/README.md)

## Provenance

The [evidence index](../reports/paper/RESEARCH_INDEX.json) identifies the scope, methodology, versions, observations and limits of each study. [The cohort adapter](../app/research_evidence.py) checks the archived policy hashes, reads test supports, and loads each comparison from its own artifact. In particular:

- Original standard and grouped CIC metrics come from the original evaluation, while expanded CIC comparisons use the common held-out rows after training-overlap exclusions.
- The archived raw 80/20 evaluation is a within-pool comparison. Previously inspected CIC and IoT replays are diagnostics. The new reserved Mirai, DNS, and web evaluation has separate provenance.
- The Somfy 7-1 alias remains quarantined. Its affected cohort has no selectable metrics.
- The adaptive policy is a research candidate. Its deployment gate, model artifact IDs, false negatives and rare-behavior support remain visible.
- Nonzero error rates near 0% and 100% retain additional precision. The confusion view supports absolute counts and actual-class normalization. Unsupported recall is labeled unavailable.

No models needed refitting for the dashboard. The [verification receipt](../reports/paper/RESEARCH_VERIFICATION.json) records a configured completion of the full tests and real browser outcomes. The browser capture program checks all research sections, image export geometry, download data, and narrow viewport overflow.

Use the course template for the final recording. The slide order, timing suggested for 8–9 minutes, and image choices are in the screenshot guide. Use exact goal wording from the original approval before finalizing the Goals slide. [Approved goals reference](APPROVED_GOALS_REFERENCE.md)
