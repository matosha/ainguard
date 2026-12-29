"use strict";

/* AInguard operator console — vanilla JS, no build step, no CDN. */

const state = {
  token: localStorage.getItem("ainguard_token") || "",
  agents: [],
  selectedTargets: new Set(),
  asks: [],
  probes: [],        // recent probe runs (kind=probe)
  expanded: new Map(),
  activeProbeId: null,
  activeProbe: null,
  approvals: [],     // instructions held awaiting an operator decision
  blastPaused: false, // [blast].paused: the fleet is frozen fleet-wide
  // Targets a fan-out held back while paused: { askId, skipped }. The API
  // response is the only place this is reported — /api/asks/{id} can only list
  // what was enqueued — so it is carried here until the operator asks something
  // else. The durable record is the `instruction.skipped` audit row.
  lastSkipped: null,
  history: [],
  historyAgent: "",
  procedures: [],      // standard procedures (patch / security / custom)
  procEditId: null,     // procedure id being edited, or null for a new one
  autoQuestion: null,   // question last auto-generated from the CVE field
  askFilter: "",
  tab: "asks",
  currentView: "overview",
};

const $ = (sel) => document.querySelector(sel);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};
/* --------------------------------------------------------------- toasts + copy */

/** Lightweight toast stack, bottom-right. Replaces alert() for non-blocking
 *  outcomes: the operator keeps their place instead of being yanked into a
 *  modal that hides the thing that just failed. */
function toastStack() {
  let stack = $("#toast-stack");
  if (!stack) {
    stack = el("div", "toast-stack");
    stack.id = "toast-stack";
    stack.setAttribute("aria-live", "polite");
    document.body.appendChild(stack);
  }
  return stack;
}

function dismissToast(t) {
  t.classList.add("fade");
  setTimeout(() => t.remove(), 350);
}

function toast(msg, kind = "info") {
  const t = el("div", "toast toast-" + kind, msg);
  toastStack().appendChild(t);
  setTimeout(() => dismissToast(t), 4500);
}

// The server allocates the task ID only after planning. Keep a local reference
// for each pending request, including failures that never receive a task ID.
let nextRequestId = 1;
function taskToast() {
  const ref = `request #${nextRequestId++}`;
  const t = el("div", "toast task-toast");
  const icon = el("span", "task-spinner");
  icon.setAttribute("aria-hidden", "true");
  const label = el("strong", "", `Task creation in progress… (${ref})`);
  const body = el("div", "task-toast-body");
  body.append(label);
  t.append(icon, body);
  toastStack().appendChild(t);
  return {
    accepted(id) {
      t.classList.add("toast-ok");
      icon.className = "";
      icon.textContent = "✓";
      label.textContent = `Task accepted (ID ${id.slice(0, 8)})`;
      setTimeout(() => dismissToast(t), 3000);
    },
    failed(reason, title = `Task creation failed (${ref})`) {
      t.classList.add("toast-bad");
      icon.className = "";
      icon.textContent = "✕";
      label.textContent = title;
      body.append(el("div", "task-reason", reason));
      const close = el("button", "task-dismiss", "Close");
      close.type = "button";
      close.onclick = () => dismissToast(t);
      t.append(close);
    },
  };
}

/** Clipboard with a fallback path (loopback http is a secure context in
 *  modern browsers, but the fallback keeps this working in odd setups). */
async function copyText(text, btn) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch (_) {
    const ta = el("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
    ta.remove();
  }
  if (btn) {
    const orig = btn.textContent;
    btn.textContent = ok ? "copied ✓" : "copy failed";
    setTimeout(() => { btn.textContent = orig; }, 1200);
  } else {
    toast(ok ? "Copied to clipboard" : "Copy failed", ok ? "ok" : "bad");
  }
}

/* ------------------------------------------------------------- api plumbing */

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  if (opts.body) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    showTokenModal();
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const body = await res.json();
      msg = body.message || msg;
    } catch (_) { /* non-json */ }
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  if (res.status === 204) return null;
  return res.json();
}

function showTokenModal() {
  $("#token-overlay").classList.remove("hidden");
  $("#token-input").focus();
}
$("#token-save").addEventListener("click", () => {
  const t = $("#token-input").value.trim();
  if (!t) return;
  state.token = t;
  localStorage.setItem("ainguard_token", t);
  $("#token-overlay").classList.add("hidden");
  $("#token-input").value = "";
  refreshAll();
});

/* ---------------------------------------------------------------- time fmt */

function fmtWhen(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  const now = new Date();
  const diff = (now - d) / 1000;
  if (diff < 0) return "now";
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return d.toLocaleString();
}
function fmtDur(ms) {
  if (ms == null) return "";
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/* ------------------------------------------------------------------ agents */

/** Look up an already-loaded agent by id (detail payloads carry only the id). */
function agentById(id) {
  return state.agents.find((a) => a.id === id) || hostNames.get(id) || null;
}

async function loadAgents() {
  await loadFleetSummary(true);
  if (state.currentView === 'inventory') await refreshFleet();
}

function renderSummary() {
  const {connected,total} = state.fleet;
  const dot = connected > 0 ? "dot-ok" : "dot-dim";
  $("#summary").innerHTML =
    `<span class="dot ${dot}"></span> ${numberOf(connected)} connected · ${numberOf(total)} total`;
}

/* ---------------------------------------------------- confirm + agent removal */

/** Reusable modal confirm. Resolves true on Confirm, false on Cancel/dismiss,
 *  or "alt" when the caller offered a third choice.
 *
 *  opts.altLabel — label for that third choice, shown between Cancel and
 *                  Confirm; omit to keep the dialog a plain yes/no.
 *  opts.okLabel  — label for the confirm button (default "Confirm").
 *  opts.danger   — paint the confirm button as the destructive choice.
 *  The overlay is always hidden before the promise settles. */
function confirmDialog(title, body, opts = {}) {
  return new Promise((resolve) => {
    const overlay = $("#confirm-overlay");
    const okBtn = $("#confirm-ok");
    const cancelBtn = $("#confirm-cancel");
    const altBtn = $("#confirm-alt");
    $("#confirm-title").textContent = title;
    $("#confirm-body").textContent = body;

    okBtn.textContent = opts.okLabel || "Confirm";
    okBtn.classList.toggle("danger", !!opts.danger);
    okBtn.classList.toggle("primary", !opts.danger);
    if (opts.altLabel) {
      altBtn.textContent = opts.altLabel;
      altBtn.classList.remove("hidden");
    } else {
      altBtn.classList.add("hidden");
    }

    const done = (result) => {
      okBtn.removeEventListener("click", onOk);
      cancelBtn.removeEventListener("click", onCancel);
      altBtn.removeEventListener("click", onAlt);
      overlay.classList.add("hidden");
      resolve(result);
    };
    const onOk = () => done(true);
    const onCancel = () => done(false);
    const onAlt = () => done("alt");

    okBtn.addEventListener("click", onOk);
    cancelBtn.addEventListener("click", onCancel);
    altBtn.addEventListener("click", onAlt);
    overlay.classList.remove("hidden");
    cancelBtn.focus();
  });
}

/** Offer the two ways to take an agent out of the fleet, having first fetched
 *  what each one costs.
 *
 *  Retiring is the default: the agent stops authenticating and stops taking
 *  work, and everything it ever did stays readable. Purging is the old hard
 *  delete — the server cascades it through sessions, instructions and results
 *  — so it is offered only behind a confirmation that names the exact counts
 *  it would destroy. */
async function openAgentRemoval(a) {
  let impact = null;
  try {
    impact = await api(`/api/agents/${a.id}/impact`);
  } catch (_) {
    // No counts, no purge offer: destroying a record whose size we cannot
    // state is the one thing this dialog exists to prevent. Retiring needs no
    // counts, so it stays available.
    impact = null;
  }

  // The impact response is the fresher snapshot — the agent list is up to one
  // poll behind the state the server just reported.
  const retired = (impact ? impact.status : a.status) === "retired";
  const host = (impact && impact.hostname) || a.hostname;
  if (retired) {
    if (!impact) {
      toast(`Could not read what purging ${host} would destroy; nothing was done.`, "bad");
      return;
    }
    if (await confirmPurge(host, impact)) deleteAgent(a.id, true);
    return;
  }

  const kept = impact
    ? `Its record stays fully readable: ${impact.sessions} sessions, ` +
      `${impact.instructions} instructions, ${impact.results} results.`
    : `Its record stays fully readable.`;
  const closes = impact && impact.open_instructions
    ? `\n\n${impact.open_instructions} still-open instruction(s) are closed as superseded — ` +
      `a retired agent never polls again, and leaving them open would hold ` +
      `fleet-wide change capacity.`
    : "";
  const cost = impact && impact.instructions
    ? `\n\nPurging instead destroys ${impact.instructions} instructions, ` +
      `${impact.results} results and ${impact.sessions} sessions outright. ` +
      `That cannot be undone.`
    : "";

  const choice = await confirmDialog(
    `Unlink ${host}?`,
    `Retiring unlinks it: its certificate stops authenticating immediately, so it ` +
      `cannot check in or take new work, and it drops out of every fleet-wide ask. ` +
      kept + closes + cost,
    { altLabel: impact ? "Purge…" : null }
  );
  if (choice === true) deleteAgent(a.id, false);
  else if (choice === "alt" && impact && (await confirmPurge(host, impact))) {
    deleteAgent(a.id, true);
  }
}

/** The last step before an irreversible purge: restate, with the concrete
 *  counts, exactly what is about to be destroyed. */
function confirmPurge(host, impact) {
  return confirmDialog(
    `Permanently purge ${host}?`,
    `This deletes the agent and cascades through everything it produced. ` +
      `Nothing here is recoverable:\n\n` +
      `· ${impact.sessions} sessions — its phase history and summaries\n` +
      `· ${impact.instructions} instructions — every command it ran\n` +
      `· ${impact.results} results — every stdout/stderr it returned\n` +
      `· its context frame: ${impact.has_context ? "present" : "none"}\n\n` +
      `Only the audit-log entry survives. This cannot be undone.`,
    { okLabel: "Purge permanently", danger: true }
  );
}

/** Drop every local reference to an agent that no longer exists server-side. */
function forgetAgent(id) {
  state.agents = state.agents.filter((a) => a.id !== id);
  state.selectedTargets.delete(id);
  if (state.historyAgent === id) state.historyAgent = "";
  populateHistoryFilter();
}

/** DELETE an agent: retire (the default) or purge. A retired agent still
 *  exists, so both paths re-read the fleet rather than guessing locally. */
async function deleteAgent(id, purge) {
  // Never leave the modal up, whatever the request does.
  $("#confirm-overlay").classList.add("hidden");
  try {
    await api("/api/agents/" + id + (purge ? "?purge=true" : ""), { method: "DELETE" });
  } catch (e) {
    if (e.status !== 404) {
      // Already gone is fine; anything else is a real failure.
      toast((purge ? "Purge" : "Unlink") + " failed: " + e.message, "bad");
      return;
    }
  }
  // Either way it can no longer take work, so it must not stay a target.
  state.selectedTargets.delete(id);
  // A purged agent is gone; a retired one stays in the list, badged as such.
  if (purge) forgetAgent(id);
  await loadAgents().catch(() => {});
  if (purge || state.tab === "history") loadHistory().catch(() => {});
}

/** Hostnames carried by more than one agent, so callers can add a short id to
 *  tell those rows apart. */
function duplicateHostnames() {
  const counts = new Map();
  for (const a of state.agents) {
    counts.set(a.hostname, (counts.get(a.hostname) || 0) + 1);
  }
  return new Set(
    [...counts].filter(([, n]) => n > 1).map(([hostname]) => hostname)
  );
}

/* ---------------------------------------------------------------- ask form */

// Forms keep their own selection even when inventory refreshes.
function renderTargets(prefix, ids) {
  const box = $("#" + prefix + "-targets");
  box.replaceChildren(el("legend", "", "Target agents"));
  const all = el("input");
  all.type = "checkbox";
  all.checked = ids === null; // Only an existing, explicitly fleet-scoped schedule.
  const label = el("label", "check");
  label.append(all, "All eligible agents (excludes Monitor)");
  const list = el('div','remote-picker');
  box.append(label,list);
  all.disabled = state.fleet.eligible > 100 || !state.fleet.eligible;
  if (prefix === 'ask') $('#ask-btn').disabled = !state.fleet.eligible;
  if (!state.fleet.eligible) box.append(el('p','hint',taskEligibilityMessage()));
  if (state.fleet.eligible > 100) box.append(el('p','hint','Select up to 100 explicit targets. Fleet-wide execution is disabled above 100.'));
  remoteTargets(list,ids||[]);
  list.onchange=()=>{all.checked=false;};
  all.onchange=()=>{if(all.checked)remoteTargets(list,[]);};
}

function taskEligibilityMessage() {
  if (!state.fleet.active) return "No active agents. Check the Fleet page for enrollment and agent status.";
  if (!state.fleet.eligible) {
    const who = 'All active agents are';
    return who + " in Monitor mode. Monitor reports inventory and connectivity only. It cannot run tasks, including update reviews.";
  }
  return "No active agent can run tasks. Check operating modes on the Fleet page.";
}

function formTargets(prefix) {
  const box = $("#" + prefix + "-targets");
  if (prefix === "ask" && !state.fleet.eligible) {
    toast(taskEligibilityMessage(), "bad");
    return null;
  }
  if (box.querySelector("input").checked && !box.querySelector('input').disabled) return 'all';
  const picker=box.querySelector('.remote-picker');
  if(!picker.ready){toast('Wait for target validation or review unavailable agents.','bad');return null;}
  const ids = [...picker.chosen.keys()];
  if (!ids.length) toast("Select eligible agents or explicitly choose all.", "bad");
  return ids.length ? ids : null;
}

function eligibleAgent(a) {
  return a?.status === "active" && ["passive", "moderate", "aggressive"].includes(a.mode);
}

function inventoryTargets() {
  return [...state.selectedTargets];
}

function describeScope(ids) {
  if (ids === "all" || ids === null) {
    return "All eligible agents (currently " + state.fleet.eligible + "; excludes Monitor). Membership can change.";
  }
  return ids.map(id => (agentById(id)?.hostname || "Unavailable") + " · " + id.slice(0, 8)).join(", ");
}

async function submitAsk() {
  if (!$("#confirm-overlay").classList.contains("hidden")) return;
  const cmd = $("#ask-input").value.trim();
  if (!cmd) return;
  const targets = formTargets("ask");
  if (!targets) return;
  const scope = describeScope(targets);
  const advisory_id = askAdvisory;
  const title = advisory_id ? "Review read-only assessment · " + advisory_id : "Review task";
  if (!await confirmDialog(title, cmd + "\n\nTargets: " + scope, {okLabel: "Run task"})) return;
  const update_check = $("#ask-update").checked;
  const origin = location.hash;
  closeAskModal();
  if (!advisory_id) {
    $("#prompt").value = "";
    $("#ask-input").value = "";
  }
  const notice = taskToast();
  try {
    const res = await api("/api/ask", {
      method: "POST",
      body: JSON.stringify({ question: cmd, targets, update_check, advisory_id }),
    });
    state.lastSkipped = (res.skipped || []).length
      ? { askId: res.ask_id, skipped: res.skipped }
      : null;
    if (res.skipped?.length) {
      const summary = res.targets.length ? "Partially accepted" : "No targets queued";
      notice.failed(res.skipped.map(s => `${s.hostname}: ${s.reason}`).join("\n"),
        `${summary} (ID ${res.ask_id.slice(0, 8)})`);
    } else {
      notice.accepted(res.ask_id);
    }
    if (location.hash === origin) switchTab("asks");
  } catch (e) {
    notice.failed(e.message || "The node did not return a response.");
    if ($("#ask-modal-overlay").classList.contains("hidden")) {
      if (advisory_id && location.hash === origin) openAskModal({advisory_id, question:cmd});
      else if (!advisory_id && !$("#ask-input").value) $("#ask-input").value = cmd;
    }
  }
}

$("#ask-form").addEventListener("submit", (e) => {
  e.preventDefault();
  submitAsk();
});

async function loadAsks() {
  state.asks = await api("/api/asks?kind=ask");
  for (const id of state.expanded.keys()) {
    if (!state.asks.some(a => a.id === id)) state.expanded.delete(id);
    else if (state.expanded.get(id)?.status === "open") await refreshExpanded(id);
  }
  renderAsks();
}

function renderAsks() {
  const box = $("#asks-list");
  box.innerHTML = "";

  if (!state.asks.length) {
    box.appendChild(
      el("div", "empty", "No task runs yet. Choose New task or create a schedule.")
    );
    return;
  }

  for (const a of state.asks) {
    if (![a.question,a.status,a.id].join(" ").toLowerCase().includes(state.askFilter)) continue;
    const card = el("div", "ask-card");
    const expanded = state.expanded.has(a.id);

    // Header row
    const header = el("div", "ask-card-header");
    header.appendChild(el("span", "ask-uuid", a.id.slice(0, 8)));
    header.appendChild(el("span", "chip-status st-" + a.status, a.status));
    header.appendChild(el("span", "ask-question", a.question));
    header.appendChild(el("span", "ask-time", (a.created_by === "scheduler" ? "Scheduled" : "Manual") + " · " + a.total + (a.total === 1 ? " agent · " : " agents · ") + fmtWhen(a.created_at)));
    card.appendChild(header);

    // Actions
    const actions = el("div", "ask-card-actions");

    const expandBtn = el("button", "btn small expand-btn",
      expanded ? "Hide agents" : "Show agents");
    expandBtn.type = "button";
    expandBtn.addEventListener("click", () => toggleAskExpand(a.id));
    actions.appendChild(expandBtn);

    const detailBtn = el("button", "btn small detail-btn", "View details");
    detailBtn.type = "button";
    detailBtn.addEventListener("click", () => location.hash = "task/" + a.id);
    actions.appendChild(detailBtn);

    card.appendChild(actions);

    // Expandable agent list
    const agentBox = el("div", "ask-card-agents" + (expanded ? "" : " hidden"));
    if (expanded) {
      renderAskAgents(agentBox, a.id);
    }
    card.appendChild(agentBox);

    box.appendChild(card);
  }
}

async function refreshExpanded(id) {
  try {
    const detail = await api("/api/asks/" + id);
    if (state.expanded.has(id)) state.expanded.set(id, detail);
  } catch (e) {
    state.expanded.delete(id);
    toast(e.message, "bad");
  }
}

async function toggleAskExpand(id) {
  if (!state.expanded.delete(id)) {
    state.expanded.set(id, null);
    renderAsks();
    await refreshExpanded(id);
  }
  renderAsks();
}

function verificationBadge(t) {
  const pending = t.verification === "pending";
  const pass = ["passed", "expected"].includes(t.verification);
  const label = {pending: "Verifying goal…", passed: "Goal verified", expected: "Goal verified · expected negative", failed: "Goal failed", unverified: "Not verified"};
  const badge = el("span", "chip-status st-" + (pending ? "pending" : pass ? "completed" : "failed"));
  const check = el("input");
  check.type = "checkbox";
  check.disabled = true;
  check.checked = pass;
  check.indeterminate = pending;
  check.setAttribute("aria-label", "Model verified the task goal");
  badge.append(check, " " + label[t.verification]);
  badge.title = t.verification_note || "";
  return badge;
}

function renderAskAgents(box, askId) {
  const ask = state.expanded.get(askId);
  if (!ask) {
    box.appendChild(el("div", "empty", "Loading…"));
    return;
  }
  if (!ask.targets || !ask.targets.length) {
    box.appendChild(el("div", "empty", "No agents targeted."));
    return;
  }

  for (const t of ask.targets) {
    const row = el("div", "ask-agent-row");
    row.appendChild(el("span", "ask-agent-host", t.hostname));
    row.appendChild(el("span", "chip-status ask-agent-status st-" + t.status, t.status));
    if (t.verification) row.append(verificationBadge(t));
    box.appendChild(row);
  }
}

/** Shared by task details and process checks: the per-host result cards for one
 *  ask/probe run. `ask` is a /api/asks/{id} payload. */
function renderAskDetailInto(box, ask) {
  const head = el("div", "ask-detail-head");
  head.appendChild(el("span", "ask-cmd", ask.question));
  const copyBtn = el("button", "btn ghost small copy-btn", "copy");
  copyBtn.type = "button";
  copyBtn.title = "Copy this ask's question";
  copyBtn.setAttribute("aria-label", copyBtn.title);
  copyBtn.addEventListener("click", () => copyText(ask.question, copyBtn));
  head.appendChild(copyBtn);
  head.appendChild(
    el("span", "hint", `${new Set(ask.targets.map(t => t.agent_id)).size} agents · ${ask.targets.length} steps · ${ask.status}`)
  );
  box.appendChild(head);

  // Hosts the fan-out held back. Only this run's own POST response carries
  // them, so the notice is shown for the ask it belongs to and nowhere else.
  if (state.lastSkipped && state.lastSkipped.askId === ask.id) {
    const note = el("div", "skipped-note");
    const n = state.lastSkipped.skipped.length;
    note.appendChild(
      el("div", "skipped-head", `${n} host${n === 1 ? "" : "s"} held back — nothing was sent to them:`)
    );
    for (const s of state.lastSkipped.skipped) {
      const row = el("div", "skipped-row");
      row.appendChild(el("span", "host-name", s.hostname));
      row.appendChild(el("span", "chip-status risk-" + s.risk, s.risk));
      row.appendChild(el("span", "host-sub", s.reason));
      note.appendChild(row);
    }
    box.appendChild(note);
  }

  const cards = el("div", "host-cards");
  const groups = new Map(), names = new Map();
  for (const t of ask.targets) {
    if (!groups.has(t.agent_id)) {
      groups.set(t.agent_id, []);
      names.set(t.hostname, (names.get(t.hostname) || 0) + 1);
    }
    groups.get(t.agent_id).push(t);
  }
  for (const [id, steps] of groups) {
    const first = steps[0], agent = agentById(id);
    const card = el("section", "host-card");
    const header = el("div", "host-card-head");
    const name = el("strong", "host-name", first.hostname || id);
    name.title = id;
    if (names.get(first.hostname) > 1) name.append(" · " + id.slice(0,8));
    if (agent?.last_ip) name.append(el("span","host-name-ip"," · "+agent.last_ip));
    header.append(name, steps.length === 1 ? stepTiming(first) : el("span","host-sub",steps.length+" steps"));
    card.append(header);
    steps.forEach((t,index) => {
      const step = el("div","task-step");
      if (steps.length > 1) {
        const heading = el("div","step-head");
        heading.append(el("strong","","Step "+(index+1)),stepTiming(t));
        step.append(heading);
      }

      const verdict = el("div","task-verdict");
      verdict.append(el("span","task-key","State"),
        el("span","chip-status st-"+t.status,t.status.replaceAll("_"," ")),
        el("span","task-key","Verification"),
        t.verification ? verificationBadge(t) : el("span","hint","Not requested"));
      step.append(verdict);
      if (t.verification_note) step.append(el("div","task-reason","Reason: "+t.verification_note));
      const failure = failureReason(t);
      if (failure && t.verification !== "expected") step.append(el("div","failure-reason","Execution failure: "+failure));

      const command = el("div","step-field");
      const content = el("div","step-command");
      content.append(el("code","host-cmd",t.command || "No command issued"));
      if (t.command) {
        const copy = el("button","btn ghost small copy-btn","Copy");
        copy.type = "button";
        copy.setAttribute("aria-label","Copy command for "+first.hostname);
        copy.onclick = () => copyText(t.command,copy);
        content.append(copy);
      }
      command.append(el("span","task-key","Command"),content);
      const output = el("div","step-field");
      output.append(el("span","task-key","Output"),resultOutput(t));
      step.append(command,output);
      card.append(step);
    });
    if (agent?.context_statement) {
      const context=el("details","host-ctx");
      context.append(el("summary","","Asset context"),el("p","",agent.context_statement));
      card.append(context);
    }
    cards.append(card);
  }
  box.append(cards);
}

function stepTiming(t) {
  const values = [];
  if (!t.fresh_session && t.status === "pending") values.push("Queued behind current work");
  const stamp=t.dispatched_at || t.created_at;
  if (stamp) values.push((t.dispatched_at ? "Dispatched " : "Created ")+new Date(stamp).toLocaleString());
  if (t.duration_ms != null) values.push(fmtDur(t.duration_ms));
  if (t.exit_code != null) values.push("Exit "+t.exit_code);
  if (t.timed_out) values.push("Timed out");
  const info=el("span","host-sub",values.join(" · "));
  if(t.completed_at) info.title="Completed "+new Date(t.completed_at).toLocaleString();
  return info;
}

/* --------------------------------------------------------------- processes */

async function loadProbes() {
  const probes = await api("/api/asks?kind=probe");
  state.probes = probes;
  renderProbes();
  if (state.activeProbeId && !probes.some((p) => p.id === state.activeProbeId)) {
    state.activeProbeId = null;
    state.activeProbe = null;
    renderProbeDetail();
  }
}

function renderProbes() {
  const box = $("#probes-list");
  box.innerHTML = "";
  if (!state.probes.length) {
    box.appendChild(
      el("div", "empty", "No probe runs yet. Hit “Check processes” to scan the fleet.")
    );
    return;
  }
  for (const p of state.probes) {
    const row = el(
      "div",
      "ask-row-item probe-item" + (state.activeProbeId === p.id ? " sel" : "")
    );
    row.appendChild(el("span", "chip-status probe-chip", "probe"));
    row.appendChild(el("span", "chip-status st-" + p.status, p.status));
    row.appendChild(el("span", "ask-cmd", p.question));
    row.appendChild(el("span", "ask-when", fmtWhen(p.created_at)));
    row.addEventListener("click", () => {
      state.activeProbeId = p.id;
      renderProbes();
      loadProbeDetail();
    });
    box.appendChild(row);
  }
}

async function loadProbeDetail() {
  if (!state.activeProbeId) {
    state.activeProbe = null;
    renderProbeDetail();
    return;
  }
  try {
    state.activeProbe = await api(`/api/asks/${state.activeProbeId}`);
  } catch (e) {
    state.activeProbe = null;
  }
  renderProbeDetail();
}

function renderProbeDetail() {
  const box = $("#probe-detail");
  box.innerHTML = "";
  if (!state.activeProbe) return;
  renderAskDetailInto(box, state.activeProbe);
}

async function submitProbe() {
  const btn = $("#probe-btn");
  btn.disabled = true;
  try {
    const targets = inventoryTargets();
    if (!targets.length) return toast("Select eligible agents first.", "bad");
    if (!await confirmDialog("Review process check", describeScope(targets))) return;
    const res = await api("/api/probe", {
      method: "POST",
      body: JSON.stringify({ targets, kind: "processes" }),
    });
    state.activeProbeId = res.ask_id;
    state.lastSkipped = (res.skipped || []).length
      ? { askId: res.ask_id, skipped: res.skipped }
      : null;
    state.activeProbe = null;
    await loadProbes();
    await loadProbeDetail();
  } catch (e) {
    toast("Probe failed: " + e.message, "bad");
  } finally {
    btn.disabled = false;
  }
}

$("#probe-btn").addEventListener("click", () => {
  submitProbe();
});

/* ----------------------------------------------------------------- history */

async function loadHistory() {
  const q = new URLSearchParams({ limit: "100" });
  if (state.historyAgent) q.set("agent", state.historyAgent);
  const rows = await api("/api/history?" + q.toString());
  if (JSON.stringify(rows) === JSON.stringify(state.history) && $("#history").childElementCount) return;
  state.history = rows;
  renderHistory();
}

function failureReason(r) {
  if (r.policy_rejected) return "Policy rejected the command: " + r.policy_rejected;
  if (r.status === "rejected") return r.decision_note || "Command rejected before execution.";
  if (r.status === "expired") return "No result received before the deadline.";
  if (r.timed_out) return "Command timed out.";
  if (r.status === "failed") {
    return r.exit_code == null ? "Execution failed without an exit code." : "Command returned exit code " + r.exit_code + ".";
  }
  return "";
}

function resultOutput(r) {
  const box = el("div", "result-output");
  for (const stream of ["stdout", "stderr"]) {
    if (!r[stream]) continue;
    box.append(el("span", "stream-label", stream),
      el("pre", "host-out" + (stream === "stderr" ? " err" : ""), r[stream]));
  }
  if (!r.stdout && !r.stderr) {
    const waiting = ["pending", "awaiting_approval", "approved", "dispatched"].includes(r.status);
    const message = waiting ? "Awaiting result" : !r.dispatched_at && ["rejected", "superseded"].includes(r.status)
      ? "Not executed" : "No output returned";
    box.append(el("span", "hint", message));
  }
  if (r.truncated) box.append(el("span", "hint", "Output truncated by agent"));
  return box;
}

// Shared by Tasks → History and Inventory → Details.
function historyEntry(r, showAgent) {
  const reason = failureReason(r);
  const row = el("article", "asset-hist-row" + (reason ? " has-failure" : ""));
  const top = el("div", "asset-hist-top");
  top.append(el("span", "chip-status st-" + r.status, r.status.replaceAll("_", " ")));
  if (showAgent) top.append(el("strong", "", r.hostname));
  const when = el("time", "hist-when", fmtWhen(r.created_at));
  when.title = new Date(r.created_at).toLocaleString();
  top.append(when);
  if (r.exit_code != null) top.append(el("span", "hist-dur", "Exit " + r.exit_code));
  if (r.duration_ms != null) top.append(el("span", "hist-dur", fmtDur(r.duration_ms)));
  row.append(top);

  const fields = el("dl", "history-fields");
  const field = (label, value) => {
    const dd = el("dd");
    dd.append(value);
    fields.append(el("dt", "", label), dd);
  };
  const origin = el("div", "hist-origin", r.origin || r.purpose || "Session instruction");
  const source = !r.ask_id ? "Session" : r.created_by === "scheduler" ? "Scheduled check" : "Check";
  origin.append(el("code", "history-id", source + " ID: " + (r.ask_id || r.session_id)));
  field("Origin", origin);
  field("Command", el("code", "hist-cmd", r.command || "No command recorded"));
  if (reason) field("Failure", el("div", "failure-reason", reason));
  field("Output", resultOutput(r));
  row.append(fields);
  return row;
}

function renderHistory() {
  const box = $("#history");
  const failuresOnly = $("#history-failures").checked;
  const rows = failuresOnly ? state.history.filter(failureReason) : state.history;
  box.replaceChildren();
  if (!rows.length) {
    box.append(el("div", "empty", failuresOnly ? "No failures in recent history." : "No command history yet."));
  }
  for (const row of rows) box.append(historyEntry(row, true));
}

$("#history-failures").addEventListener("change", renderHistory);

/* -------------------------------------------------------------- approvals */

async function loadApprovalCount(){
  state.pendingCount=await api('/api/approvals/count');
  renderApprovalBadges();
}
async function loadApprovals() {
  const [next]=await Promise.all([api('/api/approvals'),loadApprovalCount()]);
  if ($("#approvals-list").childElementCount && JSON.stringify(next) === JSON.stringify(state.approvals)) return;
  state.approvals = next;
  for (const id of approvalNotes.keys()) {
    if (!next.some(r => r.id === id)) approvalNotes.delete(id);
  }
  renderApprovals();
}

/** Mirror the held-change count in the top bar and on the navigation rail. Both read the
 *  same rows the operator can act on, so the count is never a number with
 *  nothing behind it. */
function renderApprovalBadges() {
  const n = state.pendingCount || 0;
  $("#pending").textContent = n || "";
  const chip = $("#approvals-chip");
  chip.classList.toggle("hidden", n === 0);
  chip.textContent = `${numberOf(n)} awaiting approval`;

}

function renderApprovals() {
  renderApprovalBadges();
  const box = $("#approvals-list");
  box.innerHTML = "";
  if (!state.approvals.length) {
    box.appendChild(
      el("div", "empty", "Nothing is held. Commands the policy gate blocks for a decision appear here.")
    );
    return;
  }
  const dupes = duplicateHostnames();
  for (const r of state.approvals) {
    const card = el("div", "approval-card");

    const head = el("div", "approval-head");
    const name = el("span", "host-name");
    name.appendChild(document.createTextNode(r.hostname));
    if (dupes.has(r.hostname)) {
      name.appendChild(el("span", "agent-sid", `#${r.agent_id.slice(0, 8)}`));
    }
    head.appendChild(name);
    head.appendChild(el("span", "chip-status st-awaiting_approval", "held"));
    if (r.risk) head.appendChild(el("span", "chip-status risk-" + r.risk, r.risk));
    head.appendChild(el("span", "appr-when", `requested ${fmtWhen(r.requested_at)}`));
    card.appendChild(head);

    card.appendChild(el("div", "appr-cmd", "$ " + r.command));
    const sub = [`t${r.seq}`];
    if (r.purpose) sub.push(r.purpose);
    if (r.policy_rule) sub.push("gate: " + r.policy_rule);
    card.appendChild(el("div", "appr-sub", sub.join(" · ")));

    // The note is the planner's only description of what was wrong, so the
    // reject path insists on it here as well as on the server.
    const actions = el("div", "approval-actions");
    const note = el("input", "appr-note");
    note.value = approvalNotes.get(r.id) || "";
    note.oninput = () => approvalNotes.set(r.id, note.value);
    note.type = "text";
    note.placeholder = "note (required to reject)";
    actions.appendChild(note);

    const approve = el("button", "btn primary small", "Approve");
    approve.type = "button";
    approve.addEventListener("click", async () => {
      if (await confirmDialog("Approve for " + r.hostname + " · " + r.agent_id.slice(0,8) + "?", r.command, {okLabel:"Approve operation"})) {
        await decideApproval(r.id, note.value.trim(), true);
      }
    });

    const reject = el("button", "btn small", "Reject");
    reject.type = "button";
    reject.addEventListener("click", () => {
      if (!note.value.trim()) {
        toast("A rejection needs a note: it is the planner's only feedback.", "bad");
        note.focus();
        return;
      }
      decideApproval(r.id, note.value.trim(), false);
    });

    actions.appendChild(reject);
    actions.appendChild(approve);
    card.appendChild(actions);
    box.appendChild(card);
  }
}

async function decideApproval(id, note, approve) {
  try {
    await api(`/api/approvals/${id}/${approve ? "approve" : "reject"}`, {
      method: "POST",
      // Both payloads are JSON; an approve may carry a note too.
      body: JSON.stringify(note ? { note } : {}),
    });
  } catch (e) {
    toast((approve ? "Approval" : "Rejection") + " failed: " + e.message, "bad");
  }
  await loadApprovals().catch(() => {});
  // Approving releases the command on the agent's next check-in, so the
  // outcome lands in history shortly after.
  if (state.tab === "history") loadHistory().catch(() => {});
}

$("#approvals-chip").addEventListener("click", () => switchTab("approvals"));

/* --------------------------------------------------------------- node state */

/* ------------------------------------------------------------------ asset detail */

// The per-asset drawer is loaded by profile.js.

/* --------------------------------------------------------------- procedures */

async function loadProcedures() {
  state.procedures = await api("/api/procedures");
  renderProcedures();
}

function renderProcedures() {
  const box = $("#procedures-list");
  box.innerHTML = "";
  if (!state.procedures.length) {
    box.appendChild(
      el(
        "div",
        "empty",
        "No schedules yet. Choose New schedule to add a recurring task."
      )
    );
    return;
  }
  for (const p of state.procedures) {
    const row = el("div", "proc-row" + (p.enabled ? "" : " off"));
    const main = el("div", "proc-main");

    const head = el("div", "proc-head");
    head.appendChild(el("span", "chip-status kind-" + p.kind, p.kind));
    head.appendChild(el("span", "proc-name", p.name));
    head.append(labelShortcut('schedule',p.id));
    head.appendChild(el("span", "proc-cron", p.cron_expr === "0 * * * *" ? "Hourly · UTC" : p.cron_expr + " UTC"));
    head.appendChild(
      el("span", "proc-on-tag" + (p.enabled ? "" : " off"), p.enabled ? "on" : "paused")
    );
    main.appendChild(head);

    if (p.description) main.appendChild(el("div", "proc-desc", p.description));
    main.appendChild(el("div", "proc-q", p.question));
    const scope = describeScope(p.agent_ids);
    main.appendChild(el("div", "proc-desc", scope + " · " + (p.update_check ? "Update review with fallback" : "Single command")));
    main.appendChild(
      el(
        "div",
        "proc-meta",
        p.last_run_at ? `last run ${fmtWhen(p.last_run_at)}` : "never run"
      )
    );
    row.appendChild(main);

    const acts = el("div", "proc-actions");
    const run = el("button", "btn primary small", "Run now");
    run.type = "button";
    run.title = "Dispatch this procedure to the selected hosts right now";
    run.addEventListener("click", () => runProcedure(p, run));
    const en = el("button", "btn small", p.enabled ? "Pause" : "Resume");
    en.type = "button";
    en.title = p.enabled
      ? "Stop scheduling this procedure (Run now still works)"
      : "Put this procedure back on its cron schedule";
    en.addEventListener("click", () => setProcedureEnabled(p, en));
    const edit = el("button", "btn small", "Edit");
    edit.type = "button";
    edit.addEventListener("click", () => openProcModal(p));
    const del = el("button", "btn small danger", "Delete");
    del.type = "button";
    del.addEventListener("click", () => deleteProcedure(p, del));
    acts.appendChild(run);
    acts.appendChild(en);
    acts.appendChild(edit);
    acts.appendChild(del);
    row.appendChild(acts);

    box.appendChild(row);
  }
}

/** Paste an advisory id and the question gets written for you — the point of
 *  the security kind is one field, not a prompt-writing exercise. */
function cveQuestion(cve) {
  return `Check whether this host is affected by ${cve}. Identify the vulnerable package(s), the version(s) installed here, and whether a fixed version is available. Report: affected (with package names and versions) or clean.`;
}

function maybeAutoQuestion() {
  if ($("#proc-kind").value !== "security") return;
  const cve = $("#proc-cve").value.trim().toUpperCase();
  if (!cve) return;
  const q = cveQuestion(cve);
  const box = $("#proc-question");
  // Never clobber a question the operator wrote by hand.
  if (box.value.trim() === "" || box.value.trim() === state.autoQuestion) {
    box.value = q;
  }
  state.autoQuestion = q;
}

function openProcModal(p) {
  state.procEditId = p ? p.id : null;
  state.autoQuestion = null;
  $("#proc-modal-title").textContent = p ? `Edit — ${p.name}` : "New schedule";
  $("#proc-name").value = p ? p.name : "";
  $("#proc-kind").value = p ? p.kind : "patch";
  $("#proc-cve").value = (p && p.cve) || "";
  $("#proc-desc").value = (p && p.description) || "";
  $("#proc-question").value = p ? p.question : "";
  $("#proc-cron").value = p ? p.cron_expr : "0 2 * * *";
  readSchedule();
  $("#proc-enabled").checked = p ? p.enabled : false;
  $("#proc-update").checked = !!p?.update_check;
  renderTargets("proc", p ? p.agent_ids : inventoryTargets());
  $("#proc-cve-label").classList.toggle("hidden", $("#proc-kind").value !== "security");
  $("#proc-overlay").classList.remove("hidden");
  $("#proc-name").focus();
}

function closeProcModal() {
  $("#proc-overlay").classList.add("hidden");
  state.procEditId = null;
  state.autoQuestion = null;
}

async function setProcedureEnabled(p, btn) {
  if (!p.enabled && !await confirmDialog("Enable schedule?", p.name + " · " + p.cron_expr + " UTC\n" + describeScope(p.agent_ids))) return;
  btn.disabled = true;
  try {
    await api(`/api/procedures/${p.id}`, {
      method: "PUT",
      body: JSON.stringify({ enabled: !p.enabled }),
    });
    toast(`Schedule “${p.name}” ${p.enabled ? "paused" : "resumed"}`, "ok");
    await loadProcedures();
  } catch (e) {
    toast(`Could not update “${p.name}”: ` + e.message, "bad");
    btn.disabled = false;
  }
}

async function deleteProcedure(p, btn) {
  btn.disabled = true;
  const ok = await confirmDialog(
    `Delete “${p.name}”?`,
    "The procedure is removed from the schedule. Its completed runs stay in history.",
    { confirmLabel: "Delete", danger: true }
  ).catch(() => false);
  if (!ok) {
    btn.disabled = false;
    return;
  }
  try {
    await api(`/api/procedures/${p.id}`, { method: "DELETE" });
    toast(`Schedule “${p.name}” deleted`, "ok");
    await loadProcedures();
  } catch (e) {
    toast("Delete failed: " + e.message, "bad");
    btn.disabled = false;
  }
}

async function runProcedure(p, btn) {
  if (!await confirmDialog("Run schedule now?", p.name + "\n" + describeScope(p.agent_ids))) return;
  btn.disabled = true;
  try {
    const res = await api(`/api/procedures/${p.id}/run`, { method: "POST" });
    if (!res.targets.length) {
      toast(
        `“${p.name}” fired but no active agents matched the selection.`,
        "bad"
      );
    } else {
      toast(`“${p.name}” fired: ${res.targets.length} host(s) queued`, "ok");
      // Land on the run, the way a manual ask does.
      state.lastSkipped =
        (res.skipped || []).length > 0
          ? { askId: res.ask_id, skipped: res.skipped }
          : null;
      switchTab("asks");
    }
  } catch (e) {
    toast("Run failed: " + e.message, "bad");
  } finally {
    btn.disabled = false;
  }
}

$("#proc-new-btn").addEventListener("click", () => openProcModal(null));
$("#proc-cancel").addEventListener("click", closeProcModal);
$("#proc-close").addEventListener("click", closeProcModal);
$("#proc-kind").addEventListener("change", (e) => {
  $("#proc-cve-label").classList.toggle("hidden", e.target.value !== "security");
  maybeAutoQuestion();
});
$("#proc-cve").addEventListener("input", maybeAutoQuestion);
$("#proc-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const targets = formTargets("proc");
  if (!targets) return;
  const body = {
    targets,
    update_check: $("#proc-update").checked,
    name: $("#proc-name").value.trim(),
    kind: $("#proc-kind").value,
    description: $("#proc-desc").value.trim() || null,
    question: $("#proc-question").value.trim(),
    cron_expr: $("#proc-cron").value.trim(),
    enabled: $("#proc-enabled").checked,
  };
  if ((body.enabled || targets === "all") && !await confirmDialog("Review schedule",
    body.name + " · " + body.cron_expr + " UTC · " + (body.enabled ? "Enabled" : "Paused") + "\n" + describeScope(targets))) return;
  const btn = $("#proc-save");
  btn.disabled = true;
  try {
    if (state.procEditId) {
      // `description: null` clears the field; an unchanged value is a no-op.
      await api(`/api/procedures/${state.procEditId}`, {
        method: "PUT",
        body: JSON.stringify(body),
      });
      toast("Schedule updated", "ok");
    } else {
      await api("/api/procedures", {
        method: "POST",
        body: JSON.stringify(body),
      });
      toast("Schedule created", "ok");
    }
    closeProcModal();
    await loadProcedures();
  } catch (err) {
    toast("Could not save: " + err.message, "bad");
  } finally {
    btn.disabled = false;
  }
});

$("#asset-close").addEventListener("click", () =>
  $("#asset-overlay").classList.add("hidden")
);
$("#asset-overlay").addEventListener("click", (e) => {
  if (e.target === $("#asset-overlay")) $("#asset-overlay").classList.add("hidden");
});
$("#proc-overlay").addEventListener("click", (e) => {
  if (e.target === $("#proc-overlay")) closeProcModal();
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (!$("#confirm-overlay").classList.contains("hidden")) return $("#confirm-cancel").click();
  $("#asset-overlay").classList.add("hidden");
  closeProcModal();
  closeAskModal();
});

async function loadStatus() {
  const s = await api("/api/status");
  state.planner = s.planner;
  renderDefaults(s);
  state.blastPaused = !!s.blast_paused;
  $("#policy").textContent = state.blastPaused ? "Change dispatch paused" : "Change dispatch subject to node policy";
  const banner = $("#blast-banner");
  banner.classList.toggle("hidden", !state.blastPaused);
  if (state.blastPaused) {
    // Static markup only — nothing from the API is interpolated here.
    // Read-only and package-query work still goes out: the pause is what lets
    // an operator watch a fleet they have frozen, so don't imply total silence.
    banner.innerHTML =
      `<b>Fleet paused.</b> <code>[blast].paused</code> is set: change work is held ` +
      `back and no new change is dispatched, until an operator resumes it. ` +
      `Read-only asks and probes still run — hosts whose translation turns out to ` +
      `be a change are skipped and listed with the ask.`;
  }
}

/* ------------------------------------------------------------------ tabs */

function switchTab(tab) {
  if (location.hash === "#" + tab) refreshAll();
  else location.hash = tab;
}
$("#history-agent").addEventListener("change", (e) => {
  state.historyAgent = e.target.value;
  loadHistory().catch(() => {});
});

/* ----------------------------------------------------------------- polling */

$("#refresh-btn").addEventListener("click", () => refreshAll());

/* ---------------------------------------------------------- ask modal */

let askAdvisory, previousQuestion;
function openAskModal(proposal) {
  askAdvisory = proposal?.advisory_id;
  const assessment = Boolean(askAdvisory);
  if (assessment) {
    previousQuestion = $("#ask-input").value;
    $("#ask-input").value = proposal.question;
  }
  $("#ask-title").textContent = assessment ? "Review advisory assessment" : "Run a task";
  $("#ask-source").classList.toggle("hidden", !assessment);
  $("#ask-source").textContent = assessment ? askAdvisory + " · Local model draft. Review the question and choose assets. Each reports its package or program list for local assessment. Only read-only checks are allowed." : "";
  $("#ask-label").textContent = assessment ? "Proposed question · edit before running" : "Task instructions";
  $("#ask-input").rows = assessment ? 6 : 3;
  $("#ask-btn").textContent = assessment ? "Review task" : "Run task";
  renderTargets("ask", assessment ? [] : inventoryTargets());
  $("#ask-update").closest("label").classList.toggle("hidden", assessment);
  $("#ask-update").checked = false;
  $("#ask-modal-overlay").classList.remove("hidden");
  $("#ask-input").focus();
}

function closeAskModal() {
  if (askAdvisory) {
    $("#ask-input").value = previousQuestion;
    askAdvisory = undefined;
  }
  $("#ask-modal-overlay").classList.add("hidden");
}

$("#ask-open-btn").addEventListener("click", openAskModal);
$("#ask-modal-close").addEventListener("click", closeAskModal);
$("#ask-modal-overlay").addEventListener("click", (e) => {
  if (e.target === $("#ask-modal-overlay")) closeAskModal();
});

/* ---------------------------------------------------------- inventory */

function renderInventory() {
  const list = $("#inventory-list");
  const scope = state.selectedTargets.size ? state.selectedTargets.size + " selected" : "No agents selected";
  $("#probe-btn").disabled = !state.selectedTargets.size;
  $("#probe-scope").textContent = scope;
  $("#inventory-task").textContent = "New task · " + scope;
  const count = $("#inventory-count");

  list.innerHTML = "";

  const q = $('#inventory-search').value;
  const filtered = state.agents;
  count.textContent = scope;

  if (!filtered.length) {
    list.appendChild(el("div", "empty", q ? `No agents match "${q}".` : "No agents on this page. Check the filters or return to the first page."));
    return;
  }

  for (const a of filtered) {
    const row = el("div", "inventory-row");
    const select = el("input");
    select.type = "checkbox";
    select.setAttribute("aria-label", "Select " + a.hostname);
    select.disabled = !eligibleAgent(a);
    if (a.mode === "monitor") select.title = "Monitor mode: inventory and connectivity only";
    select.checked = state.selectedTargets.has(a.id);
    select.onclick = e => e.stopPropagation();
    select.onchange = () => {
      $("#groups").value = "";
      if(select.checked && state.selectedTargets.size>=100){select.checked=false;return toast('Select at most 100 agents.','bad');}
      if (select.checked) {state.selectedTargets.add(a.id);rememberHost(a);}
      else state.selectedTargets.delete(a.id);
      renderInventory();
    };
    row.appendChild(select);
    row.appendChild(el("span", "dot " + (a.connected ? "dot-ok" : "dot-dim")));

    const main = el("div", "inventory-main");
    const host = el("div", "inventory-host");
    host.appendChild(document.createTextNode(a.hostname));
    host.appendChild(el('span','agent-sid',`#${a.id.slice(0,8)}`));
    main.appendChild(host);

    const meta = [a.status, a.connected ? 'connected' : 'offline', a.distribution ? `${a.distribution} ${a.release}` : a.os, a.last_ip,'Inventory: '+a.coverage,...(a.labels||[]).map(l=>'#'+l)].filter(Boolean);
    if (a.mode === "monitor") meta.push("Inventory only · tasks disabled");
    if (a.session) meta.push("Session: " + a.session.phase);
    if (a.context_statement) meta.push(a.context_statement);
    if (a.last_seen_at) meta.push(`seen ${fmtWhen(a.last_seen_at)}`);
    else meta.push("never seen");
    main.appendChild(el("div", "inventory-meta", meta.join(" · ")));

    row.appendChild(main);
    row.appendChild(el("span", "mode " + a.mode, a.mode));

    const details = el("button", "btn small", "Details");
    details.setAttribute("aria-label", "View profile for " + a.hostname);
    const remove = el("button", "btn small ghost", a.status === "retired" ? "Purge" : "Unlink");
    remove.onclick = e => { e.stopPropagation(); openAgentRemoval(a); };
    row.append(details, remove);
    row.addEventListener("click", () => openAgentDetail(a));
    list.appendChild(row);
  }
}

$("#inventory-task").addEventListener("click", openAskModal);
$("#inventory-clear").addEventListener("click", () => {
  $("#groups").value = "";
  state.selectedTargets.clear();
  renderInventory();
});
