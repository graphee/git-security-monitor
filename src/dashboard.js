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
  const data = await (await fetch("/api")).json();
  $("#workspace").textContent = data.workspace;
  $("#time").textContent = data.time
    ? "Scanned " + new Date(data.time).toLocaleString()
    : "No scans yet";
  if (data.gaps.length) {
    $("details").hidden = false;
    $("summary").textContent =
      "Incomplete coverage · " + data.gaps.length + " checks to review";
    for (const g of data.gaps) $("#warnings").append(tag("li", g));
  }
  for (const p of data.projects) $("#projects").add(new Option(p, p));
  const list = $("#list"),
    detail = $("#detail"),
    copy = $("#copy"),
    area = $("textarea");
  function show(group, button) {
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
    area.value = "Loading…";
    copy.disabled = true;
    $("#status").textContent = "";
    const request = ++seq;
    fetch(
      "/prompt?" +
        new URLSearchParams({ repo: f.repo, id: f.id, time: data.time }),
    )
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
    list.replaceChildren();
    list.scrollTop = 0;
    detail.hidden = true;
    if (!groups.length)
      list.append(
        tag(
          "p",
          !data.time
            ? "Run gsm scan " + data.workspace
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
  for (const el of document.querySelectorAll("input,select"))
    el.oninput = render;
  render();
}
start().catch(() => {
  $("#time").textContent = "Scan unavailable. Reload to try again.";
});
