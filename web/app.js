"use strict";

// Harmless examples: each is recognisable, none is a working exploit chain.
const SAMPLES = {
  "Python pickle": "gASVHQAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSFlFKULg==",
  "Java": "rO0ABXNyABFqYXZhLnV0aWwuSGFzaFNldLpEhZWWuLc0AwAAeHBzcgA6b3JnLmFwYWNoZS5jb21tb25zLmNvbGxlY3Rpb25zLmZ1bmN0b3JzLkludm9rZXJUcmFuc2Zvcm1lcgAAAAAAAAAA",
  "PHP": "O:4:\"User\":2:{s:4:\"name\";s:5:\"terry\";s:7:\"isAdmin\";b:0;}",
  "ViewState": "/wEPDwUKLTEyMzQ1Njc4OTBkGAIDD2QWAjw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpb",
  "Node": "{\"user\":\"_$$ND_FUNC$$_function (){ return 1 }()\"}"
};

const FILES = ["__init__", "detect", "analyzers", "triage"];
const MAX_CHARS = 1_000_000;
const $ = (id) => document.getElementById(id);
let assess = null;

// Everything from the blob is untrusted, so it only ever reaches the page as text.
function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function row(list, name, value) {
  if (!value || !value.length) return;
  const dd = el("dd", Array.isArray(value) ? undefined : value);
  if (Array.isArray(value)) {
    const ul = el("ul");
    value.forEach((item) => ul.append(el("li", item)));
    dd.append(ul);
  }
  list.append(el("dt", name), dd);
}

function show(report) {
  const box = $("result");
  const { severity, headline, next_step: next } = report.verdict;
  box.replaceChildren();
  box.className = severity;
  box.append(el("p", severity === "none" ? "No match" : severity, "sev"), el("h2", headline), el("p", next));
  if (report.format !== "unknown") {
    const list = el("dl");
    row(list, "format", `${report.format} (${Math.round(report.confidence * 100)}%: ${report.reason})`);
    row(list, "encoding", `${report.layers.join(" → ")}, ${report.bytes} bytes`);
    row(list, "structure", report.summary);
    row(list, "classes", report.classes);
    row(list, "danger", report.danger);
    row(list, "MAC?", report.macs);
    row(list, "notes", report.notes);
    box.append(list);
  }
  box.hidden = false;
  box.scrollIntoView({ block: "nearest" });
}

function run() {
  const blob = $("blob").value;
  $("status").textContent = "";
  if (!assess) return;
  if (!blob.trim()) {
    $("status").textContent = "Paste a blob first, or try one of the examples.";
    return;
  }
  if (blob.length > MAX_CHARS) {
    $("status").textContent = "That's over a million characters. Use the command-line version for blobs this big.";
    return;
  }
  try {
    show(JSON.parse(assess(blob)));
  } catch (error) {
    console.error(error);
    $("status").textContent = "crumble couldn't read that blob. Please report it on GitHub, without any sensitive data.";
  }
}

async function load() {
  const python = await loadPyodide();
  python.FS.mkdirTree("/home/pyodide/crumble");
  await Promise.all(FILES.map(async (name) => {
    const response = await fetch(`crumble/${name}.py`);
    if (!response.ok) throw new Error(`${name}.py: HTTP ${response.status}`);
    python.FS.writeFile(`/home/pyodide/crumble/${name}.py`, await response.text());
  }));
  return python.runPython(`
import json, sys
sys.path.insert(0, "/home/pyodide")
from crumble import analyze, detect, normalize, triage

def assess(blob):
    norm = normalize(blob.encode("utf-8", "surrogatepass"))
    fmt, confidence, reason = detect(norm)
    a = analyze(fmt, norm, encrypted="__VIEWSTATEENCRYPTED" in blob)
    v = triage(a)
    return json.dumps({
        "layers": norm.layers, "bytes": len(norm.data), "format": fmt,
        "confidence": confidence, "reason": reason, "summary": a.summary,
        "classes": a.classes, "danger": a.danger, "notes": a.notes,
        "macs": [f"{k} …{h[-24:]}" for k, h in a.details.get("mac_candidates", {}).items()],
        "verdict": {"severity": v.severity, "headline": v.headline, "next_step": v.next_step},
    })

assess
`);
}

for (const [name, blob] of Object.entries(SAMPLES)) {
  const button = el("button", name);
  button.type = "button";
  button.addEventListener("click", () => { $("blob").value = blob; run(); });
  $("samples").append(button);
}
$("form").addEventListener("submit", (event) => { event.preventDefault(); run(); });

load().then((fn) => {
  assess = fn;
  $("go").disabled = false;
  $("go").textContent = "Check this blob";
  if ($("blob").value.trim()) run();
}).catch((error) => {
  console.error(error);
  $("go").textContent = "Couldn't load";
  $("status").textContent = "Python didn't load. Check your connection or content blocker, then reload the page.";
});
