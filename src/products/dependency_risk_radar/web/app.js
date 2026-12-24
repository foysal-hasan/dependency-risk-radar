import { $, action, api as call, busy, el, say, showUser } from "/static/common.js";

const api = (path, ...rest) => call("/dependency-risk-radar" + path, ...rest);
const POLL_MS = 1500, PAGE = 50, MAX_FILES = 20;
const SKIPPED = /(^|\/)(node_modules|\.venv|venv|\.git|dist|build|__pycache__|vendor)\//;
const SUPPORTED = /(^|\/)(package(-lock)?\.json|npm-shrinkwrap\.json|pyproject\.toml|(uv|poetry)\.lock|[^/]*requirement[^/]*\.(txt|in))$/i;
const LEVELS = ["urgent", "soon", "watch", "clear"];
let scan = null, timer = 0, oldest = null;

// New scan
function chosen() {
  const folder = [...$("folder").files].filter((f) => SUPPORTED.test(f.webkitRelativePath) && !SKIPPED.test(f.webkitRelativePath));
  return [...folder.map((f) => [f, f.webkitRelativePath]), ...[...$("files").files].map((f) => [f, f.name])];
}
function showChosen() {
  const files = chosen();
  $("chosen").textContent = files.length ? `${files.length} file(s): ${files.map(([, name]) => name).join(", ")}` : $("folder").files.length ? "No supported files were found in this folder." : "";
  const project = $("new-form").elements.project;
  if (!project.value && $("folder").files.length) project.value = $("folder").files[0].webkitRelativePath.split("/")[0].slice(0, 80);
}
$("folder").onchange = $("files").onchange = showChosen;
$("new-form").onsubmit = (e) => {
  e.preventDefault();
  const files = chosen(), body = new FormData();
  busy(e.submitter, "Uploading…", async () => {
    if (!files.length) throw new Error("Choose a folder or some files first.");
    if (files.length > MAX_FILES) throw new Error(`These are ${files.length} files. Scan at most ${MAX_FILES} at a time.`);
    body.append("project", e.target.elements.project.value);
    for (const [file, name] of files) body.append("files", file, name);
    const saved = await api("/scans/files", "POST", body);
    e.target.reset(); showChosen(); location.hash = `#scan/${saved.id}`;
  });
};
$("example").onclick = (e) => busy(e.target, "Loading…", async () => { location.hash = `#scan/${(await api("/scans/example", "POST")).id}`; });
$("curl").textContent = `curl ${location.origin}/api/v1/dependency-risk-radar/scans/files \\\n  -H "Authorization: Bearer $KEY" \\\n  -F project=web-shop -F files=@package.json -F files=@package-lock.json`;

// Lists
async function loadScans(older = false) {
  const list = await api(`/scans?limit=${PAGE}` + (older && oldest ? `&before=${oldest}` : ""));
  oldest = list.at(-1)?.id ?? oldest;
  $("older").hidden = list.length < PAGE;
  if (!older) $("scans").replaceChildren();
  $("scans").append(...list.map((s) => row(el("a", { href: `#scan/${s.id}`, textContent: s.project }), s.package_count ?? (s.status === "failed" ? "Failed" : "Scanning"), s.levels?.urgent ?? "", s.levels?.soon ?? "", `${new Date(s.created_at).toLocaleString()}, ${s.created_by}`)));
  if (!older && !list.length) $("scans").append(el("tr", {}, el("td", { colSpan: 5 }, "No scans yet. ", el("a", { href: "#new", textContent: "Add your first project." }))));
}
const row = (...cells) => el("tr", {}, ...cells.map((c) => el("td", {}, c)));
$("older").onclick = (e) => busy(e.target, "Loading…", () => loadScans(true));
async function loadNames() {
  const list = await api("/accepted-names");
  $("names").replaceChildren(...list.map((n) => row(n.name, n.ecosystem, `${n.created_by}, ${new Date(n.created_at).toLocaleDateString()}`, action("Remove", (e) => busy(e.target, "Removing…", async () => { await api(`/accepted-names/${n.id}`, "DELETE"); await loadNames(); })))));
  if (!list.length) $("names").append(el("tr", {}, el("td", { colSpan: 4, textContent: "None yet. You can confirm a name in a scan that reports it." })));
}

// One scan
async function openScan(id) {
  $("report").hidden = $("delete").hidden = true; $("title").textContent = ""; $("facts").textContent = ""; $("not-checked").textContent = "";
  $("level").value = ""; $("direct").checked = false;
  show(await api(`/scans/${id}`));
}
function show(fresh) {
  const first = scan?.id !== fresh.id || scan.status !== fresh.status;
  scan = fresh;
  $("delete").hidden = false; $("title").textContent = scan.project; $("not-checked").textContent = scan.not_checked;
  $("facts").textContent = scan.status === "checking" ? "Reading the files. This takes a few seconds." : scan.error ?? `${scan.package_count.toLocaleString()} packages from ${scan.file_names.join(", ")}. Added ${new Date(scan.created_at).toLocaleString()} by ${scan.created_by}.`;
  $("report").hidden = !scan.report;
  if (scan.report) {
    if (first) renderReport();
    renderPlan();
  }
  follow();
}
function follow() {
  clearTimeout(timer);
  if (!scan || (scan.status !== "checking" && scan.plan_status !== "working")) return;
  const id = scan.id;
  timer = setTimeout(async () => {
    try { const fresh = await api(`/scans/${id}`); if (scan?.id === id) show(fresh); } catch (e) { if (scan?.id === id) { say(e.message, true); follow(); } }
  }, POLL_MS);
}
function renderReport() {
  const { report, changes, levels } = scan;
  $("levels").replaceChildren(...LEVELS.map((l) => el("div", { className: l }, el("dt", { textContent: l === "clear" ? "no findings" : l }), el("dd", { textContent: levels[l] }))));
  $("changes").textContent = changes ? `Since the scan of ${new Date(changes.since).toLocaleString()}: ${changes.new.length} new finding(s), ${changes.resolved.length} resolved.` : "";
  const notes = [...report.notes];
  if (report.left_out) notes.push(`${report.left_out} more packages with lower scores have findings and are not shown.`);
  notes.push("Licence results are not legal advice. A look-alike name is a reason to check, not proof of bad intent.");
  $("notes").replaceChildren(...notes.map((textContent) => el("li", { textContent })));
  renderPackages();
}
function renderPackages() {
  const level = $("level").value, isNew = new Set(scan.changes?.new);
  const list = scan.report.packages.filter((p) => (!level || p.level === level) && (!$("direct").checked || p.direct));
  $("packages").replaceChildren(...list.map((p) => {
    const where = p.direct ? "direct" : p.via.length ? `via ${p.via.join(" > ")}` : "indirect";
    const score = el("span", { className: `score ${p.level}`, textContent: p.score }); score.setAttribute("aria-label", `Score ${p.score}, ${p.level}`);
    return el("details", {}, el("summary", {}, score, el("span", { className: "name" }, `${p.name} ${p.versions.join(", ")}`, el("small", { textContent: `${p.ecosystem}, ${where}${p.dev ? ", development only" : ""}` })), el("span", { className: "what", textContent: p.findings.map((f) => f.title).join(". ") })),
      el("div", { className: "findings" }, ...p.findings.flatMap((f) => [el("h3", { textContent: f.title + (isNew.has(f.id) ? " (new)" : "") }), el("p", { textContent: f.evidence }), el("p", { textContent: f.fix }), f.rule === "typosquat" && action("I checked this name", (e) => accept(e.target, p))])));
  }));
  if (!list.length) $("packages").append(el("p", { textContent: "Nothing matches. No findings from these rules does not prove that a package is safe." }));
}
const accept = (button, p) => busy(button, "Saving…", async () => { await api("/accepted-names", "POST", { ecosystem: p.ecosystem, name: p.name }); return `New scans will not report the name “${p.name}”. This one stays as it is.`; });
$("level").onchange = $("direct").onchange = renderPackages;

function renderPlan() {
  const { plan, plan_status: status, plan_error: error } = scan, parts = [];
  if (status === "working") parts.push(el("p", { className: "note", textContent: "The AI is writing a fix plan. This can take a minute." }));
  if (error) parts.push(el("p", { className: "note", textContent: `No new fix plan: ${error}` }));
  if (plan) {
    const problems = [...plan.rejected, ...plan.urgent_not_covered.map((i) => `Urgent finding that the plan does not cover: ${i}`)];
    if (plan.not_sent) problems.push(`${plan.not_sent} findings were too many to send to the AI.`);
    parts.push(el("div", { className: "plan" }, el("h2", { textContent: "Fix plan by the AI" }), el("p", { textContent: plan.summary }),
      plan.steps.length ? el("ol", {}, ...plan.steps.map((s) => el("li", {}, el("strong", { textContent: s.title }), el("p", { textContent: `${s.why} ${s.action}` }), el("small", { textContent: s.finding_ids.join(", ") })))) : el("p", { textContent: "No step could be verified." }),
      problems.length > 0 && el("details", {}, el("summary", { textContent: `${problems.length} thing(s) to know about this plan` }), el("ul", { className: "removed" }, ...problems.map((textContent) => el("li", { textContent }))))));
  }
  if (scan.report.packages.length && status !== "working") parts.push(el("div", { className: "row" }, action(plan ? "Write a new plan" : "Write a fix plan with AI", (e) => busy(e.target, "Starting…", async () => show(await api(`/scans/${scan.id}/plan`, "POST")))), el("small", { textContent: "Sends package names, versions, download addresses and findings to Anthropic." })));
  $("plan").replaceChildren(...parts);
}
$("delete").onclick = (e) => { if (confirm(`Delete this scan of “${scan.project}”?`)) busy(e.target, "Deleting…", async () => { await api(`/scans/${scan.id}`, "DELETE"); location.hash = "#scans"; }); };

const VIEWS = { new: () => {}, scans: () => loadScans(), names: loadNames, scan: openScan };
async function route() {
  const [name, id] = location.hash.slice(1).split("/"), view = VIEWS[name] && (name !== "scan" || id) ? name : "new";
  clearTimeout(timer); scan = null;
  for (const v of Object.keys(VIEWS)) $(`${v}-view`).hidden = v !== view;
  document.querySelectorAll("nav a").forEach((a) => (a.hash === `#${view}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  say("Loading…");
  try { await VIEWS[view](id); say(""); } catch (e) { say(e.message, true); }
}
addEventListener("hashchange", route);
showUser().then(route, (e) => say(e.message, true));
