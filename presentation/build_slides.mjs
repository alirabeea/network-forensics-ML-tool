import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const folder = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(folder);
const runtime = process.env.CS565_RUNTIME ?? path.join(os.homedir(), ".cache/codex-runtimes/codex-primary-runtime/dependencies");
const modules = path.join(runtime, "node/node_modules");
process.env.RUNTIME_NODE_MODULES ??= modules;
const resolve = createRequire(path.join(modules, "package.json"));
const { Presentation, PresentationFile } = await import(pathToFileURL(resolve.resolve("@oai/artifact-tool")));
const evidencePath = path.join(root, "reports/paper/EXPERIMENT_EVIDENCE.json");
const evidence = JSON.parse(await fs.readFile(evidencePath, "utf8"));
const training = evidence.study;
const { monday, tuesday } = evidence.raw_reference_evaluation;
const profiles = JSON.parse(await fs.readFile(path.join(root, "reports/paper/OPERATING_POINTS.json"), "utf8"));
const followup = JSON.parse(await fs.readFile(path.join(root, "reports/paper/CAPTURE_FOLLOWUP.json"), "utf8"));
const correction = JSON.parse(await fs.readFile(path.join(root, "reports/paper/GENERALIZATION_CORRECTION.json"), "utf8"));
const expansion = JSON.parse(await fs.readFile(path.join(root, "reports/paper/DATASET_EXPANSION.json"), "utf8"));
const adaptive = JSON.parse(await fs.readFile(path.join(root, "reports/paper/ADAPTIVE_ENSEMBLE.json"), "utf8"));
const boosting = profiles.protocols.grouped.models.hist_gradient_boosting.profiles;
const later = followup.paired_followup.models["grouped/hist_gradient_boosting"]["Validated default"];
const choice = training.protocols.grouped.models.find(
  (model) => model.model === training.protocols.grouped.selected_model,
);
const deck = Presentation.create({ slideSize: { width: 1280, height: 720 } });
const navy = "#182f47";
const muted = "#456078";
const teal = "#1e696f";
const white = "#ffffff";
const font = "Arial";
const descriptions = {
  logistic_regression: "Logistic Regression",
  random_forest: "Random Forest",
  hist_gradient_boosting: "Histogram Gradient Boosting",
};
const pct = (value, decimals = 2) => value === null ? "Undefined" : (value * 100).toFixed(decimals) + "%";

function text(slide, name, value, left, top, width, height, style = {}) {
  const node = slide.shapes.add({
    name, geometry: "textbox", position: { left, top, width, height },
    fill: "none", line: { fill: "none", width: 0 },
  });
  node.text = value;
  node.text.style = {
    typeface: font, fontSize: 27, color: navy,
    verticalAlignment: "middle", insets: { left: 0, right: 0, top: 0, bottom: 0 }, ...style,
  };
  if (typeof style.fontSize === "number") node.text.fontSize = Math.round(style.fontSize * 1.5) / 1.5;
}

function slide(title, notes) {
  const page = deck.slides.add();
  page.background.fill = white;
  text(page, "slide-title", title, 76, 55, 1130, 67, { fontSize: 45, bold: true });
  page.speakerNotes.text = notes;
  return page;
}

function pairs(page, items, start = 167, step = 129) {
  for (const [index, [label, body]] of items.entries()) {
    text(page, `heading-${index}`, label, 77, start + index * step, 1110, 33, {
      fontSize: 28, color: teal, bold: true,
    });
    text(page, `body-${index}`, body, 77, start + 40 + index * step, 1080, 66, { fontSize: 25 });
  }
}

function table(page, values, left, top, width, height, firstColumnWidth = 300) {
  const columns = values[0].length;
  const colWidths = [firstColumnWidth, ...Array(columns - 1).fill((width - firstColumnWidth) / (columns - 1))];
  const t = page.tables.add({ rows: values.length, columns, left, top, width, height, columnWidths: colWidths, values });
  for (let r = 0; r < values.length; r += 1) {
    t.rows[r].height = height / values.length;
    for (let c = 0; c < columns; c += 1) {
      const cell = t.getCell(r, c);
      cell.fill = r === 0 ? navy : r % 2 ? "#edf4f6" : white;
      cell.text.style = { typeface: font, fontSize: 22, bold: r === 0, color: r === 0 ? white : navy };
    }
  }
  t.borders.assign({ style: "solid", fill: "#d5e0e8", width: 1 });
}

const cover = deck.slides.add();
cover.background.fill = navy;
text(cover, "course", "UMass Amherst  /  CS 565 Computer Security", 88, 82, 1100, 44, { fontSize: 28, color: "#a9d5d4" });
text(cover, "project-title", "Machine Learning for\nNetwork Traffic Forensic Analysis", 86, 178, 1120, 245,
     { fontSize: 65, bold: true, color: white });
text(cover, "authors", "Ali Rabeea and Mitchell Calapai", 90, 505, 950, 53, { fontSize: 34, color: white });
cover.speakerNotes.text = "Introduce the course project. We use a local tool to rank connections in saved capture files and then return to the original network evidence.";

let page = slide("What a ranked flow can tell an investigator", "Describe reviewing a large saved capture. Scores help choose what to inspect first. Endpoint logs, packet details, and context are still needed.");
pairs(page, [
  ["Triage", "Which TCP or UDP connections should an investigator review first?"],
  ["Context", "What endpoints, ports, and time range can the investigator correlate?"],
  ["Evidence", "Which capture records and independent logs support the finding?"],
]);

page = slide("Original CIC-IDS2017 data", "Source https://www.unb.ca/cic/datasets/ids-2017.html\nOriginal dataset publication https://doi.org/10.5220/0006639801080116\nThe training cohort excludes the entire Monday and Tuesday days before modeling.");
pairs(page, [
  ["100,000 labeled TCP and UDP flows", "The Wednesday through Friday sample contains 70,616 benign and 29,384 attack-labeled records."],
  ["Independent capture days", "Original Monday and Tuesday packet excerpts were held out from all model fitting and selection."],
  ["Legacy references", "CIC-IDS2017 flow boundaries and labels have published limitations. Exact file hashes and sample counts are reproducible."],
]);

page = slide("Raw capture analysis pipeline", "Source for legacy behavior https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html\nThe local adapter compares to original same-capture reference flows. On Monday, 4 values in one IAT feature disagreed; the other 20 modeled columns all agreed on the paired cohort.");
pairs(page, [
  ["1. Reconstruct flows", "Read PCAP or PCAPNG packet records and group TCP or UDP traffic by endpoint pair and protocol."],
  ["2. Score compatible features", "Apply saved preprocessing and the trained model to 21 features. Monday reference comparison paired 6,680 flows."],
  ["3. Inspect and preserve findings", "Review a ranked flow, copy an endpoint-and-time filter, and export the analysis with capture and model hashes."],
]);

page = slide("Model comparison on the grouped holdout", "Source results/experiments/course/training.json and results/figures/course/heldout_metrics.csv\nSeed 565, randomized search with five candidates per model, five training folds. Exact and rounded overlap fell from 5,207 and 5,651 rows in the standard holdout to zero. The selected boosting model had the best grouped out-of-fold F1.");
table(page, [
  ["Model", "OOF F1", "Test F1", "Test recall", "Test FPR"],
  ...training.protocols.grouped.models.map((item) => [
    descriptions[item.model], pct(item.validation_selected.f1), pct(item.test_selected.f1),
    pct(item.test_selected.recall), pct(item.test_selected.fpr, 3),
  ]),
], 76, 170, 1130, 247, 360);
text(page, "proof", "Grouped test set: 20,001 flows with zero exact or rounded feature overlap.", 77, 465, 1120, 55, { fontSize: 24, color: muted });
text(page, "selection", "Grouped validation selected Histogram Gradient Boosting.", 77, 525, 1110, 55, { fontSize: 26, bold: true, color: teal });

page = slide("Threshold tradeoff on held-out tabular flows", "Source results/experiments/course/grouped/hist_gradient_boosting_metrics.json\nGrouped validation did not meet the combined 95% recall and 1% FPR constraint. The chosen threshold maximized training-fold F1 when the constraint was infeasible. Explain the additional missed attacks and reduced alert workload on the holdout.");
table(page, [
  ["Operating point", "False positives", "False negatives", "Test F1"],
  ["Default threshold 0.5000", String(choice.test_default.fp), String(choice.test_default.fn), pct(choice.test_default.f1)],
  ["Selected threshold 0.7542", String(choice.test_selected.fp), String(choice.test_selected.fn), pct(choice.test_selected.f1)],
  ...["Lower false positives", "Higher recall"].map((name) => [
    name, String(boosting[name].heldout.fp), String(boosting[name].heldout.fn), pct(boosting[name].heldout.f1),
  ]),
], 76, 165, 1130, 285, 385);
text(page, "threshold-limit", "The lower-FPR setting cut false alerts to 23. The combined 95% recall and 1% FPR target remained infeasible in grouped validation.", 77, 490, 1100, 105, { fontSize: 26, color: teal, bold: true });

page = slide("What happened on held-out raw captures", "Sources results/experiments/course/pcap-monday/evaluation.json and results/experiments/course/pcap-tuesday/evaluation.json\nOnly paired original labels contribute to these denominators. Tuesday's FTP-Patator family was outside training. Mention small and incomplete coverage.");
const tue = tuesday.test_selected;
table(page, [
  ["Original PCAPNG slice", "Matched flows", "Paired FPR", "Paired attack recall"],
  ["Monday", monday.matched_reference_flows.toLocaleString("en-US"), pct(monday.test_selected.fpr, 3), "Undefined"],
  ["Tuesday early", tuesday.matched_reference_flows.toLocaleString("en-US"), pct(tue.fpr, 3), pct(tue.recall)],
  ["Tuesday later", later.n.toLocaleString("en-US"), pct(later.fpr, 3), pct(later.recall)],
], 76, 165, 1130, 225, 345);
text(page, "tuesday-detail", `Boosting missed all ${tue.fn} paired attacks in the first slice and all ${later.fn} in the later slice.`,
     77, 427, 1120, 66, { fontSize: 28, color: teal, bold: true });
text(page, "paired-only", "Metrics apply to uniquely paired original reference rows. Unmatched flows remain outside the evaluation.",
     77, 518, 1090, 68, { fontSize: 23, color: muted });

page = slide("Live forensic workflow", "Open the local workspace and upload the genuine Slammer capture. Scan with the ML-only default. Then enable known threat signatures and rescan the same capture. Review coverage, the ML vote, the signature-only finding and the Wireshark filter before exporting.");
const screenshot = await fs.readFile(path.join(root, "docs", "screenshots", "results.png"));
page.images.add({
  blob: screenshot, contentType: "image/png", alt: "Hybrid results for the genuine one-packet Slammer capture",
  position: { left: 442, top: 145, width: 760, height: 538 },
});
text(page, "demo-steps", "Start with ML-only\n\nEnable signatures\n\nInspect a finding\n\nDownload evidence", 77, 185, 365, 350, { fontSize: 29 });

page = slide("Why alerts still need investigation", "Source results/figures/course/grouped_error_examples.csv and original CIC-IDS2017 reference labels. Explain candidate interpretations as hypotheses. Flow features and timing alone do not establish cause.");
pairs(page, [
  ["False positives", "A benign 11-packet Wednesday flow scored 0.9998. Its downstream volume was much larger than its upstream volume."],
  ["False negatives", "A Bot-labeled Friday flow scored 0.0138. Its two packets spanned 99 microseconds."],
  ["Generalization", "A 2017 lab dataset cannot establish alert quality for a modern network. Verify both high and low scores against independent evidence."],
]);

const compared = [
  ["Diagnostic | release", "diagnostic_rerun", "Prior weighted ensemble"],
  ["Diagnostic | retrained", "diagnostic_rerun", "Grouped generalization candidate"],
  ["Verified captures | release", "expansion_fresh", "Prior weighted ensemble"],
  ["Verified captures | expanded", "expansion_fresh", "Capture-balanced research ensemble"],
];
page = slide("High F1 masked a high false-positive rate", "Both frozen ensembles assigned the maximum vote to all 116,040 malicious flows and 2,981 benign flows on the earlier Kenjiro diagnostic. The source audit excluded Somfy 7-1 from the later independent comparison.\n\nSources\n• GENERALIZATION_CORRECTION.json, diagnostic scores\n• DATASET_EXPANSION.json, verified holdout and source integrity");
text(page, "cohort-note", "The verified holdout excluded the mislabeled Somfy 7-1 recording.",
  77, 132, 1110, 48, { fontSize: 24, color: muted });
table(page, [["Labeled cohort", "Recall", "F1", "FPR", "Balanced acc."], ...compared.map(([label, key, name]) => {
  const scores = (expansion.cohorts[key] ?? correction.cohorts[key]).results[name].profiles.Balanced;
  return [label, pct(scores.recall), pct(scores.f1), pct(scores.fpr), pct(scores.balanced_accuracy)];
})], 77, 204, 1120, 295, 380);
text(page, "retained-policy", "The expanded vote reduced false alerts and missed all 41 labeled Gafgyt flows.",
  77, 544, 1110, 60, { fontSize: 25, color: teal, bold: true });

page = slide("Missed attacks guide the next experiment", "Show the row-normalized confusion matrix, baseline comparison, and score distributions in Model Performance. All replays used ML only.\n\nSources\n• GENERALIZATION_CORRECTION.json, paired CIC and sample replays\n• GENERALIZATION_PARETO.csv, grouped validation tradeoffs");
pairs(page, [
  ["FTP-Patator", "The expanded CIC models found all 30 paired attacks. The expanded forest also flagged 39 of 244 benign flows."],
  ["Slammer and set6", "The expanded raw vote flagged neither capture. The set6 recording has no independent per-flow labels."],
  ["Capture identity", "The two 7-1 inputs shared a packet prefix and had 118,865 conflicting labels. We quarantined the honeypot alias."],
]);

page = slide("Larger fits did not guarantee better detection", "Open Training Data and select balanced accuracy on the learning curve. Every boosting point used the same held-out CIC rows and threshold. The full CSV archive covers all five days.\n\nSources\n• DATASET_EXPANSION.json, original, retained and fitted counts\n• EXPANDED_LEARNING_CURVES.csv, measured fitting sizes");
pairs(page, [
  ["Full labeled CIC archive", `${expansion.cic.original_rows.toLocaleString()} input rows. Each expanded CIC model fitted ${expansion.cic_fit.training.toLocaleString()} rows.`],
  ["Expanded PCAP-derived training", `${expansion.raw.training.rows.toLocaleString()} flows fitted per model. Capture-group validation selected a two-model vote.`],
  ["Measured learning curves", "Boosting balanced accuracy fell from 87.96% at 10,000 rows to 78.16% at full size on the same CIC holdout."],
]);

const released = adaptive.independent.results[adaptive.historical.release_name].profiles.Balanced;
const evaluated = adaptive.independent.results["Adaptive ensemble"].profiles.Balanced;
page = slide("A new capture test kept the release in place", "Show Model Performance and select Adaptive Ensemble. The pooled test contains one unseen Mirai recording prefix and two CTU normal scenarios. The port-scan behavior dominates the malicious cohort and both policies missed the single labeled command-and-control flow.\n\nSources\n• ADAPTIVE_ENSEMBLE.json, reserved evaluation\n• ADAPTIVE_TRIALS.json, group selection and trial history");
pairs(page, [
  ["Release", `${released.tp.toLocaleString()} detected attacks, ${released.fn} missed, ${released.fp} false alert.`],
  ["Adaptive trial", `${evaluated.tp.toLocaleString()} detected attacks, ${evaluated.fn} missed, ${evaluated.fp} false alerts.`],
  ["Deployment decision", "The capture-balanced vote removed one false alert and missed four extra scan flows. The scanner kept the release as the default."],
]);

page = slide("Conclusions and team presentation", "Ali Rabeea and Mitchell Calapai are the authors. Suggested recording roles: Ali presents data, reconstruction, and evaluation. Mitchell presents the interface, error cases, and limitations. Team members should confirm individual implementation attributions before recording.");
pairs(page, [
  ["Observed result", "Expanded raw training reduced false alerts on a verified holdout and lost recall on an entire attack cohort."],
  ["Forensic use", "The application supplies reviewable leads, ranked flow evidence, and portable exports."],
  ["Presenters", "Ali Rabeea presents the data, extractor, and experiments. Mitchell Calapai presents the live workflow and forensic findings."],
]);

const buildRoot = path.join(root, "tmp", "slides");
await fs.mkdir(buildRoot, { recursive: true });
const scratch = await fs.mkdtemp(path.join(buildRoot, "build-"));
const candidate = path.join(scratch, "cs565-draft.pptx");
const verified = path.join(scratch, "output", "CS565-Final-Presentation.pptx");
await fs.mkdir(path.dirname(verified));
await (await PresentationFile.exportPptx(deck)).save(candidate);
for (const [index, item] of deck.slides.items.entries()) {
  const png = await deck.export({ slide: item, format: "png", scale: 0.75 });
  await fs.writeFile(path.join(scratch, `slide-${String(index + 1).padStart(2, "0")}.png`), new Uint8Array(await png.arrayBuffer()));
}
const skill = process.env.CS565_PRESENTATION_SKILL ?? path.join(os.homedir(),
  ".codex/plugins/cache/openai-primary-runtime/presentations/26.1205.12249/skills/presentations");
const { finalizePresentation } = await import(pathToFileURL(path.join(skill, "container_tools/artifact_tool_utils.mjs")));
await finalizePresentation({
  workspaceDir: root, candidatePath: candidate, finalPath: verified,
  pythonExecutable: path.join(runtime, "python/bin/python3"),
  integrityValidatorPath: path.join(skill, "container_tools/inspect_presentation_package_integrity.py"),
  layoutValidatorPath: path.join(skill, "container_tools/inspect_presentation_layout_geometry.py"),
  layoutArgs: ["--expected-slide-size-emu", "12192000,6858000",
               "--require-native-table-slide", "5", "--require-native-table-slide", "6", "--require-native-table-slide", "7",
               "--require-native-table-slide", "10"],
  explicitTotalSlideCount: 14, requiredNativeTableOwnerSlides: [5, 6, 7, 10],
  fontPolicy: { basis: "design", families: [font] },
  verifyArtifactToolImport: true, receiptPath: path.join(scratch, "validation.json"),
});
await fs.copyFile(verified, process.env.CS565_SLIDES_OUTPUT ?? path.join(folder, "CS565-Final-Presentation.pptx"));
