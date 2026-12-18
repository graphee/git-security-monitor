const $ = (q) => document.querySelector(q);
function tag(name, value, cls = "") {
  const e = document.createElement(name);
  e.textContent = value;
  e.className = cls;
  return e;
}
let selected,
  seq = 0;
async function start() {
  const response = await fetch("./api");
  if (!response.ok) throw Error();
  let data = await response.json();
  const path = (name) => "/w/" + encodeURIComponent(name) + "/";
  const base = path(data.workspace);
  document.title = data.workspace + " · Findings · GSM";
  if (data.workspaces.length > 1) {
    const selector = $("#workspace");
    for (const name of data.workspaces) selector.add(new Option(name, name));
    selector.value = data.workspace;
    selector.onchange = () => {
      const next = selector.value;
      // Keep the label accurate until navigation completes and on browser Back.
      selector.value = data.workspace;
      if (next !== data.workspace) location.assign(path(next));
    };
    $("#workspace-name").hidden = true;
    $("#switcher").hidden = false;
  } else {
    $("#workspace-name").textContent = data.workspace;
  }
  const list = $("#list"),
    detail = $("#detail"),
    groupButton = $("#group"),
    copy = $("#copy"),
    area = $("textarea");
  function show(group, button) {
    $("#link").hidden = false;
    $("#dependencies").hidden = false;
    $("#packages").hidden = false;
    copy.textContent = "Copy prompt";
    if (selected) selected.setAttribute("aria-pressed", "false");
    selected = button;
    button.setAttribute("aria-pressed", "true");
    const f = group[0];
    detail.hidden = false;
    $("#project").textContent = f.repo;
    $("#id").textContent = f.id;
    $("#level").textContent = f.kev ? "Known exploitation" : f.severity;
    $("#level").className = f.kev ? "critical" : f.severity;
    const link = $("#link");
    link.hidden = !/^https:\/\//.test(f.link);
    if (!link.hidden) link.href = f.link;
    const packages = $("#packages");
    packages.replaceChildren();
    for (const x of group) {
      const block = tag("div", "");
      block.append(
        tag("code", x.package),
        tag("div", x.fix ? "Patched in " + x.fix : "Check advisory for a fix"),
        tag("small", [x.source, x.file].filter(Boolean).join(" · ")),
      );
      packages.append(block);
    }
    loadPrompt(
      base +
        "prompt?" +
        new URLSearchParams({ repo: f.repo, id: f.id, time: data.time }),
    );
  }
  function showGroup(project, groups) {
    selected?.setAttribute("aria-pressed", "false");
    selected = groupButton;
    groupButton.setAttribute("aria-pressed", "true");
    $("#project").textContent = project;
    $("#id").textContent = groups.length + " filtered findings";
    $("#level").textContent = "";
    $("#link").hidden = true;
    $("#dependencies").hidden = true;
    $("#packages").hidden = true;
    copy.textContent = "Copy grouped prompt";
    loadPrompt(base + "prompt/group", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        time: data.time,
        repo: project,
        ids: groups.map((g) => g[0].id),
      }),
    });
    if (innerWidth < 780) detail.scrollIntoView();
  }
  function loadPrompt(url, options) {
    area.value = "Loading…";
    area.scrollTop = 0;
    copy.disabled = true;
    $("#status").textContent = "";
    const request = ++seq;
    fetch(url, options)
      .then(async (r) => {
        if (!r.ok) throw Error();
        const value = await r.text();
        if (request === seq) {
          area.value = value;
          copy.disabled = false;
        }
      })
      .catch(() => {
        if (request === seq)
          area.value = "Unable to load prompt. Refresh the page.";
      });
  }
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(area.value);
      $("#status").textContent = "Copied";
    } catch {
      area.focus();
      area.select();
      $("#status").textContent = "Selected for manual copy";
    }
  };
  function render() {
    ++seq;
    const project = $("#projects").value,
      query = $("#search").value.trim().toLowerCase(),
      level = $("#severity").value.toLowerCase();
    const groups = data.rows.filter((g) =>
      g.some(
        (f) =>
          (!project || f.repo === project) &&
          (!level || level === f.severity || (level === "kev" && f.kev)) &&
          [f.id, f.package, f.repo, f.file]
            .join(" ")
            .toLowerCase()
            .includes(query),
      ),
    );
    $("#count").textContent = groups.length + " of " + data.rows.length;
    groupButton.disabled = !project || groups.length < 2;
    groupButton.setAttribute("aria-pressed", "false");
    groupButton.title = !project
      ? "Choose one project to group findings"
      : groups.length < 2
        ? "At least two matching findings are required"
        : "Combine all matching findings for " + project;
    groupButton.textContent = project
      ? "Group prompts (" + groups.length + ")"
      : "Group prompts";
    groupButton.onclick = groupButton.disabled
      ? null
      : () => showGroup(project, groups);
    list.replaceChildren();
    list.scrollTop = 0;
    detail.hidden = true;
    if (!groups.length)
      list.append(
        tag(
          "p",
          !data.time
            ? data.scan
              ? "Refresh the scan to check this workspace."
              : "Run gsm scan " + data.workspace
            : data.rows.length
              ? "No matching findings"
              : "No findings recorded",
        ),
      );
    for (const g of groups) {
      const f = g[0],
        button = tag("button", "");
      const line = tag("div", "", "meta");
      line.append(
        tag(
          "span",
          f.kev ? "KEV" : f.severity,
          f.kev ? "critical" : f.severity,
        ),
        tag("span", f.repo),
      );
      button.append(
        line,
        tag("code", f.id),
        tag("small", f.package + (g.length > 1 ? " +" + (g.length - 1) : "")),
      );
      button.setAttribute("aria-pressed", "false");
      button.onclick = () => {
        show(g, button);
        if (innerWidth < 780) detail.scrollIntoView();
      };
      list.append(button);
    }
    if (groups.length) show(groups[0], list.firstChild);
  }
  for (const el of document.querySelectorAll(".filters input, .filters select"))
    el.oninput = render;
  const refresh = $("#refresh"),
    time = $("#time");
  function update() {
    time.textContent = data.time
      ? "Scanned " + new Date(data.time).toLocaleString()
      : "No scans yet";
    $("details").hidden = !data.gaps.length;
    $("summary").textContent =
      "Incomplete coverage · " + data.gaps.length + " checks to review";
    $("#warnings").replaceChildren(...data.gaps.map((g) => tag("li", g)));
    const projects = $("#projects"),
      project = projects.value;
    projects.replaceChildren(new Option("All projects", ""));
    for (const p of data.projects) projects.add(new Option(p, p));
    if (data.projects.includes(project)) projects.value = project;
    render();
  }
  async function scan(resume = false) {
    refresh.disabled = true;
    refresh.setAttribute("aria-busy", "true");
    $("#refresh span").textContent = "Scanning…";
    time.textContent = data.time
      ? "Showing results from " + new Date(data.time).toLocaleString()
      : "Scanning " + data.workspace + "…";
    try {
      let options = resume
        ? undefined
        : {
            method: "POST",
            referrerPolicy: "same-origin",
            headers: { "X-GSM-Action": "scan" },
          };
      while (true) {
        const response = await fetch(base + "scan", options);
        if (!response.ok) throw Error();
        const { state } = await response.json();
        if (state === "busy") {
          time.textContent =
            "Workspace busy. Try again when the current job finishes.";
          return;
        }
        if (state === "complete") break;
        if (state !== "running") {
          time.textContent = "Scan failed. Check the workspace and try again.";
          return;
        }
        options = undefined;
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
      const result = await fetch(base + "api");
      if (!result.ok) throw Error();
      const next = await result.json();
      if (next.workspace !== data.workspace) throw Error();
      data = next;
      update();
    } catch {
      time.textContent =
        "Couldn’t load the scan status. Reload the page to check.";
    } finally {
      refresh.disabled = false;
      refresh.removeAttribute("aria-busy");
      $("#refresh span").textContent = "Refresh scan";
    }
  }
  update();
  if (data.scan) {
    refresh.hidden = false;
    refresh.title = "Scan all projects in " + data.workspace;
    refresh.onclick = () => scan();
    if (data.scan === "running") scan(true);
  }
}
start().catch(() => {
  $("#time").textContent = "Scan unavailable. Reload to try again.";
});
