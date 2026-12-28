// Friday's dashboard. Everything shown here may contain text chosen by a website, a file
// name or an AI model, so it is only ever added as text nodes, never parsed as HTML (T12).

const HEAD_BYTES = 64;
const MAX_FILE = 512 * 1024 * 1024;
const PAGE = 50;

const VERDICTS = {
  suspicious: "Suspicious",
  not_detected: "Nothing significant found",
  unknown: "Unknown",
};
const INTEL = {
  hit: "On its list of known-bad domains",
  miss: "No record of this domain",
  error: "The lookup failed",
  disabled: "Lookups are turned off",
};
const AI = {
  off: "Off",
  ready: "Ready",
  unreachable: "AI explanations unavailable (Ollama isn't running)",
  model_missing: "AI explanations unavailable (the model isn't installed)",
};
const EVENTS = {
  settings_changed: "Settings changed",
  feedback_set: "Feedback given",
  finding_deleted: "Result deleted",
  retention_purge: "Old results removed",
  all_data_deleted: "Everything deleted",
  action_status: "Action",
  suppression_removed: "Site removed from the fine list",
};

const main = document.querySelector("#main");
const $ = (id) => document.getElementById(id);

// ---------- access ----------

function takeToken() {
  const match = /^#token=([0-9a-f]{64})$/.exec(location.hash);
  if (match) {
    sessionStorage.setItem("token", match[1]);
    // Keep it out of the address bar and the browser history.
    history.replaceState(null, "", location.pathname);
  }
  return sessionStorage.getItem("token");
}
let token = takeToken();

async function request(method, path, body) {
  const headers = { Authorization: `Bearer ${token}` };
  const options = { method, headers };
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body ?? {});
  }
  let reply;
  try {
    reply = await fetch(`/api/${path}`, options);
  } catch {
    throw new Error("Friday isn't running. Start it again with: friday ui");
  }
  if (reply.status === 401) {
    throw new Error("This page has no access. Open it again with: friday ui");
  }
  if (!reply.ok) {
    const { error } = await reply.json().catch(() => ({}));
    throw new Error(error ?? `Something went wrong (${reply.status})`);
  }
  return reply;
}
const api = async (...args) => (await request(...args)).json();

// ---------- building the page ----------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined));
  return node;
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").textContent = ""), 5000);
}

/** A button that can't be pressed twice while it works, and shows its errors. */
function action(label, run, className = "") {
  return el("button", {
    type: "button",
    className,
    textContent: label,
    onclick: async (event) => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        await run(button);
      } catch (error) {
        toast(error.message);
      } finally {
        button.disabled = false;
      }
    },
  });
}

function confirmFirst(title, text, yes) {
  const dialog = $("confirm");
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-yes").textContent = yes;
  return new Promise((resolve) => {
    let answer = false;
    $("confirm-yes").onclick = () => ((answer = true), dialog.close());
    $("confirm-no").onclick = () => dialog.close();
    dialog.onclose = () => resolve(answer);
    dialog.showModal();
  });
}

const when = (iso) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

const badge = (verdict) =>
  el("span", { className: `badge ${verdict}`, textContent: VERDICTS[verdict] });

function download(text, name, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  el("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function findingList(findings) {
  return el(
    "ul",
    { className: "list" },
    findings.map((f) =>
      el(
        "li",
        {},
        el(
          "button",
          { className: "item", type: "button", onclick: () => show("finding", f.id) },
          el("div", { className: "address", textContent: f.subject.value_redacted }),
          el(
            "div",
            { className: "row small" },
            badge(f.verdict),
            f.verdict === "suspicious" ? `${f.severity} severity` : null,
            f.user_feedback === "none" ? null : `you marked this as ${f.user_feedback}`,
            el("span", { className: "muted", textContent: when(f.created_at) }),
          ),
        ),
      ),
    ),
  );
}

// ---------- views ----------

const views = {
  async overview() {
    const [status, suspicious, recent] = await Promise.all([
      api("GET", "status"),
      api("GET", "findings?verdict=suspicious&limit=5"),
      api("GET", "findings?limit=5"),
    ]);
    const input = el("input", {
      type: "text",
      id: "url",
      className: "grow",
      placeholder: "https://",
      autocomplete: "off",
      spellcheck: false,
    });
    const check = action(
      "Check",
      async () => {
        if (!input.value.trim()) return input.focus();
        const detail = await api("POST", "check/url", { url: input.value.trim() });
        await show("finding", detail.finding.id);
      },
      "primary",
    );
    input.addEventListener("keydown", (e) => e.key === "Enter" && check.click());
    return [
      el("h1", { textContent: "Check an address" }),
      el(
        "div",
        { className: "row" },
        el("label", { htmlFor: "url", textContent: "Address" }),
        input,
        check,
      ),
      el("h2", { textContent: "Status" }),
      el(
        "dl",
        { className: "facts card" },
        el("dt", { textContent: "Engine" }),
        el("dd", { textContent: `Running, version ${status.version}` }),
        el("dt", { textContent: "AI explanations" }),
        el("dd", { textContent: AI[status.ai] }),
        el("dt", { textContent: "Reputation lookups" }),
        el("dd", {
          textContent: status.intel === "on" ? "On (Quad9)" : "Off. Nothing leaves this computer",
        }),
        el("dt", { textContent: "Results stored" }),
        el("dd", { textContent: String(status.findings) }),
      ),
      el("h2", { textContent: "Worth a look" }),
      suspicious.length
        ? findingList(suspicious)
        : el("p", { className: "muted", textContent: "No suspicious results stored." }),
      el("h2", { textContent: "Latest checks" }),
      recent.length
        ? findingList(recent)
        : el("p", {
            className: "muted",
            textContent:
              "Nothing checked yet. Check an address above, or install the Chrome extension to check pages as you open them.",
          }),
    ];
  },

  async history() {
    const list = el("div");
    let before = null;
    const more = action("Show older", load);
    async function load() {
      const query = before ? `&before=${encodeURIComponent(before)}` : "";
      const found = await api("GET", `findings?limit=${PAGE}${query}`);
      if (found.length) list.append(findingList(found));
      else if (!before) list.append(el("p", { textContent: "Nothing here yet." }));
      before = found.at(-1)?.created_at ?? before;
      more.hidden = found.length < PAGE;
    }
    await load();
    return [el("h1", { textContent: "History" }), list, el("p", {}, more)];
  },

  async finding(id) {
    const detail = await api("GET", `findings/${id}`);
    const { finding: f, explanation, guides } = detail;
    const suspicious = f.verdict === "suspicious";

    /** Propose, ask, then approve or decline that exact request. */
    async function act(kind, params, title, text, yes) {
      const proposed = await api("POST", "actions", { finding_id: id, action: kind, params });
      const approve = await confirmFirst(title, text, yes);
      const done = await api("POST", `actions/${proposed.id}/decision`, { approve });
      if (done.status === "failed") throw new Error("That didn't work.");
      return approve;
    }

    const signals = f.signals.map((s) =>
      el(
        "li",
        {},
        el("strong", { textContent: s.title }),
        el(
          "dl",
          { className: "facts small" },
          Object.entries(s.evidence).flatMap(([k, v]) => [
            el("dt", { textContent: k.replaceAll("_", " ") }),
            el("dd", { textContent: String(v) }),
          ]),
          el("dt", { textContent: "rule" }),
          el("dd", { textContent: `${s.id}, weight ${s.weight}` }),
        ),
      ),
    );

    return [
      el("h1", { textContent: VERDICTS[f.verdict] }),
      el(
        "dl",
        { className: "facts card" },
        el("dt", { textContent: f.subject.kind === "file" ? "File" : "Address" }),
        el("dd", { className: "address", textContent: f.subject.value_redacted }),
        el("dt", { textContent: "Severity" }),
        el("dd", { textContent: f.severity }),
        el("dt", { textContent: "Confidence" }),
        el("dd", { textContent: f.confidence }),
        el("dt", { textContent: "Checked" }),
        el("dd", { textContent: when(f.created_at) }),
        f.subject.sha256 ? el("dt", { textContent: "SHA-256" }) : null,
        f.subject.sha256
          ? el("dd", { className: "address", textContent: f.subject.sha256 })
          : null,
        ...f.intel.flatMap((r) => [
          el("dt", { textContent: `Reputation (${r.provider})` }),
          el("dd", {
            textContent: INTEL[r.status] + (r.indicator_sent ? `. Sent: ${r.indicator_sent}` : ""),
          }),
        ]),
      ),
      el("h2", { textContent: "Why am I seeing this?" }),
      signals.length
        ? el("ul", { className: "list" }, signals)
        : el("p", {
            textContent: suspicious
              ? "The reputation service lists this domain as known-bad."
              : "None of Friday's rules noticed anything about it.",
          }),
      f.signals.length ? explanationSection(id, explanation) : null,
      el("h2", { textContent: "What this check can't tell" }),
      el(
        "ul",
        {},
        f.limitations.map((text) => el("li", { textContent: text })),
      ),
      el("h2", { textContent: "What you can do" }),
      el(
        "div",
        { className: "row" },
        f.user_feedback === "benign"
          ? null
          : action("Mark as fine", async () => {
              const site = f.subject.host;
              const text = site
                ? `Friday will stop warning you about ${site} for these reasons. If something new turns up there, you'll still hear about it.`
                : "This only marks the result. It doesn't change what Friday warns about.";
              if (await act("mark_benign", {}, "Mark as fine?", text, "Mark as fine")) {
                await show("finding", id);
              }
            }),
        f.user_feedback === "none"
          ? action("This result is wrong", async () => {
              await api("PUT", `findings/${id}/feedback`, { feedback: "incorrect" });
              await show("finding", id);
              toast("Marked as incorrect.");
            })
          : el("span", {
              className: "badge",
              textContent: `You marked this as ${f.user_feedback === "benign" ? "fine" : "incorrect"}`,
            }),
        action("Save report", async () => {
          const reply = await request("GET", `findings/${id}/report`);
          download(await reply.text(), `friday-report-${id.slice(0, 8)}.md`, "text/markdown");
        }),
        action(
          "Delete",
          async () => {
            const text = "The result is removed from this computer. This can't be undone.";
            if (await act("delete_finding", {}, "Delete this result?", text, "Delete")) {
              await show("history");
              toast("Deleted.");
            }
          },
          "danger",
        ),
      ),
      el("h2", { textContent: "Official help" }),
      el(
        "div",
        { className: "row" },
        guides.map((g) =>
          action(g.title, () =>
            act(
              "open_guidance",
              { guide_id: g.id },
              "Open this page?",
              `${g.title}. It opens in your browser.`,
              "Open",
            ),
          ),
        ),
      ),
    ];
  },

  async file() {
    const input = el("input", { type: "file", id: "file" });
    input.addEventListener("change", async () => {
      const file = input.files[0];
      if (!file) return;
      try {
        if (file.size > MAX_FILE) throw new Error("Files over 512 MB can't be checked.");
        toast("Checking…");
        const hex = (buffer) =>
          [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
        const bytes = await file.arrayBuffer();
        const detail = await api("POST", "check/file", {
          name: file.name,
          size: file.size,
          sha256: hex(await crypto.subtle.digest("SHA-256", bytes)),
          head_hex: hex(bytes.slice(0, HEAD_BYTES)),
        });
        toast("");
        await show("finding", detail.finding.id);
      } catch (error) {
        toast(error.message);
      }
    });
    return [
      el("h1", { textContent: "Check a file" }),
      el("p", {
        textContent:
          "Friday looks at the file's name, its type and its first few bytes for common tricks, such as a program dressed up as a PDF. It isn't a virus scan.",
      }),
      el("p", { textContent: "The file is read in this page. Its contents aren't stored or sent anywhere." }),
      el("p", {}, el("label", { htmlFor: "file", textContent: "File: " }), input),
    ];
  },

  async computer() {
    const { checks, listeners } = await api("GET", "device");
    const labels = { on: "On", off: "Off", unknown: "Unknown" };
    return [
      el("h1", { textContent: "This computer" }),
      el("p", {
        textContent: "Friday only reads these settings. It never changes them, and doesn't store the results.",
      }),
      checks.length
        ? el(
            "ul",
            { className: "list" },
            checks.map((c) =>
              el(
                "li",
                {},
                el(
                  "div",
                  { className: "row" },
                  el("strong", { className: "grow", textContent: c.title }),
                  el("span", { className: `badge ${c.status}`, textContent: labels[c.status] }),
                ),
                el("div", { textContent: c.why }),
                el("div", { className: "muted small", textContent: c.where }),
              ),
            ),
          )
        : el("p", { textContent: "This list is only available on macOS for now." }),
      el("h2", { textContent: "Programs accepting connections" }),
      el("p", {
        className: "muted",
        textContent:
          "Programs you're running that other programs can connect to. Being listed is normal and isn't a warning.",
      }),
      listeners === null
        ? el("p", { textContent: "This couldn't be read." })
        : listeners.length === 0
          ? el("p", { textContent: "None." })
          : el(
              "ul",
              { className: "list" },
              listeners.map((p) =>
                el(
                  "li",
                  { className: "row" },
                  el("strong", { className: "grow", textContent: p.program }),
                  el("span", { textContent: `port ${p.port}` }),
                  el("span", {
                    className: "muted",
                    textContent: p.reachable_from_network
                      ? "listens for other devices too"
                      : "this computer only",
                  }),
                ),
              ),
            ),
    ];
  },

  async settings() {
    const [settings, fine, log] = await Promise.all([
      api("GET", "settings"),
      api("GET", "suppressions"),
      api("GET", "audit"),
    ]);
    async function save(changes) {
      await api("PATCH", "settings", { changes });
      toast("Saved.");
    }
    function setting(name, title, help, type, before = async () => true) {
      const input = el("input", { type, id: name });
      const reset = () =>
        type === "checkbox" ? (input.checked = settings[name]) : (input.value = settings[name]);
      reset();
      input.addEventListener("change", async () => {
        const value =
          type === "checkbox"
            ? input.checked
            : type === "number"
              ? Number(input.value)
              : input.value.trim();
        try {
          if (!(await before(value))) return reset();
          await save({ [name]: value });
          settings[name] = value;
        } catch (error) {
          reset();
          toast(`Not saved: ${error.message}`);
        }
      });
      return el(
        "li",
        { className: "setting" },
        el(
          "div",
          {},
          el("label", { htmlFor: name }, el("strong", { textContent: title })),
          el("p", { className: "muted small", textContent: help }),
        ),
        input,
      );
    }
    return [
      el("h1", { textContent: "Settings" }),
      el(
        "ul",
        { className: "list" },
        setting(
          "notifications_enabled",
          "Notifications",
          "Tell me when a page looks suspicious. At most once every 30 minutes per site.",
          "checkbox",
        ),
        setting(
          "retention_days",
          "Keep results for (days)",
          "Older results are removed automatically. From 1 to 365.",
          "number",
        ),
        setting(
          "ai_enabled",
          "AI explanations",
          "A model running on this computer explains results in plain words. It can't change them.",
          "checkbox",
        ),
        setting("llm_model", "AI model", "The name of a model installed in Ollama.", "text"),
        setting(
          "llm_endpoint",
          "AI address",
          "Where Ollama is listening. Only this computer is accepted.",
          "text",
        ),
        setting(
          "intel_enabled",
          "Reputation lookups",
          "Ask Quad9 whether a site's domain is known to be bad.",
          "checkbox",
          (on) =>
            !on ||
            confirmFirst(
              "Turn on reputation lookups?",
              "For each site you open, its domain (such as example.com) is sent over an encrypted connection to Quad9, a non-profit DNS service. The rest of the address is never sent. Quad9 will also see your IP address.",
              "Turn on",
            ),
        ),
      ),
      el("h2", { textContent: "Sites you marked as fine" }),
      fine.length
        ? el(
            "ul",
            { className: "list" },
            fine.map((s) =>
              el(
                "li",
                { className: "row" },
                el("span", { className: "address grow", textContent: s.host }),
                action("Warn me again", async () => {
                  await api("DELETE", "suppressions", { host: s.host });
                  await show("settings");
                }),
              ),
            ),
          )
        : el("p", { className: "muted", textContent: "None." }),
      el("h2", { textContent: "Your data" }),
      el(
        "div",
        { className: "row" },
        action("Export everything", async () => {
          const reply = await request("GET", "export");
          download(await reply.text(), "friday-export.json", "application/json");
        }),
        action(
          "Delete everything",
          async () => {
            const sure = await confirmFirst(
              "Delete everything?",
              "All results, explanations, the activity log and your settings are removed from this computer. This can't be undone.",
              "Delete everything",
            );
            if (!sure) return;
            await api("POST", "delete-all", { confirm: "delete everything" });
            await show("overview");
            toast("Everything was deleted.");
          },
          "danger",
        ),
      ),
      el("h2", { textContent: "Activity log" }),
      el(
        "ul",
        { className: "list small" },
        log.length
          ? log.map((e) =>
              el(
                "li",
                { className: "row" },
                el("span", {
                  className: "grow",
                  textContent: [
                    EVENTS[e.event] ?? e.event,
                    ...Object.values(e.detail).map((v) => String(v).replaceAll("_", " ")),
                  ].join(" · "),
                }),
                el("span", { className: "muted", textContent: when(e.at) }),
              ),
            )
          : el("li", { textContent: "Nothing yet." }),
      ),
    ];
  },
};

function explanationSection(id, explanation) {
  const section = el("section");
  function fill(e) {
    const part = (title, items) =>
      items.length
        ? [
            el("h3", { textContent: title }),
            el(
              "ul",
              {},
              items.map((text) => el("li", { textContent: text })),
            ),
          ]
        : [];
    section.replaceChildren(
      el("h2", { textContent: "In plain words" }),
      el("p", {
        className: "muted small",
        textContent: `Written by an AI model on this computer (${e.model}). It can be wrong, and it didn't decide the result.`,
      }),
      ...part(
        "What was noticed",
        e.facts.map((f) => f.text),
      ),
      ...part("What isn't certain", e.uncertainty),
      ...part("What you can do", e.recommendations),
    );
  }
  if (explanation) fill(explanation);
  else {
    const note = el("p", { className: "muted" });
    section.append(
      el("h2", { textContent: "In plain words" }),
      action("Explain this with local AI", async () => {
        note.textContent = "Writing an explanation. This can take a minute…";
        try {
          fill(await api("POST", `findings/${id}/explanation`));
        } catch (error) {
          note.textContent = error.message;
        }
      }),
      note,
    );
  }
  return section;
}

let shown = 0;
async function show(name, arg) {
  const turn = ++shown;
  for (const button of document.querySelectorAll("nav button")) {
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  let content;
  try {
    content = await views[name](arg);
  } catch (error) {
    content = [
      el("h1", { textContent: "That didn't work" }),
      el("p", { textContent: error.message }),
      action("Try again", () => show(name, arg)),
    ];
  }
  if (turn !== shown) return; // something else was opened meanwhile
  main.replaceChildren(...content.filter(Boolean));
  main.focus({ preventScroll: true });
  scrollTo(0, 0);
}

for (const button of document.querySelectorAll("nav button")) {
  button.addEventListener("click", () => show(button.dataset.view));
}
addEventListener("hashchange", () => {
  token = takeToken();
  show("overview");
});
show("overview");
