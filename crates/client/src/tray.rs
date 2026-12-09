//! The control panel: a single embedded page served by the local gateway.
//!
//! The desktop builds wrap this in a window; the CLI serves it as-is. It deliberately has no build
//! step and no external assets, so the binary stays self contained and the page works offline.
//!
//! The page talks to the gateway's own `/link`, `/status` and `/guard` endpoints, which means the
//! switch and the status readout are the same code path the CLI uses — there is nothing to keep in
//! sync.
//!
//! Layout notes, because "make it look nicer" is not a specification:
//!
//! * One column on a narrow window, two columns above 720px: the line state and the switch on the
//!   left (the only thing a user acts on), the read-only detail on the right.
//! * The primary action is a real `<button role="switch">` with a visible focus ring and a label,
//!   not a div with a click handler.
//! * The latency readout keeps a short history so a degrading line is visible before it fails.
//! * Colours come from a token block that is overridden for dark mode and for forced-colors
//!   (Windows high contrast), so the page does not turn into an unreadable grey rectangle.
//! * Status text is always present in text form; colour is never the only signal.

/// The whole UI: one HTML document.
pub const DASHBOARD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Tether — private line</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #f4f5f7;
    --panel: #ffffff;
    --panel-2: #fafbfc;
    --ink: #14161a;
    --ink-2: #5b6470;
    --ink-3: #8a939f;
    --line: rgba(17, 22, 28, .09);
    --ok: #12855a;
    --ok-soft: rgba(18, 133, 90, .12);
    --bad: #c8321f;
    --bad-soft: rgba(200, 50, 31, .10);
    --warn: #9a6100;
    --warn-soft: rgba(154, 97, 0, .12);
    --accent: #2b5cff;
    --accent-soft: rgba(43, 92, 255, .10);
    --shadow: 0 1px 2px rgba(16, 24, 40, .06), 0 12px 32px -16px rgba(16, 24, 40, .28);
    --r: 14px;
    --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f1116;
      --panel: #191c23;
      --panel-2: #1f232b;
      --ink: #e9ecf1;
      --ink-2: #a2abb8;
      --ink-3: #6f7885;
      --line: rgba(255, 255, 255, .09);
      --ok: #3ecf8e;
      --ok-soft: rgba(62, 207, 142, .14);
      --bad: #ff6b57;
      --bad-soft: rgba(255, 107, 87, .13);
      --warn: #f0b34a;
      --warn-soft: rgba(240, 179, 74, .14);
      --accent: #7c9cff;
      --accent-soft: rgba(124, 156, 255, .14);
      --shadow: 0 1px 2px rgba(0, 0, 0, .5), 0 16px 40px -20px rgba(0, 0, 0, .8);
    }
  }
  /* Windows high contrast / forced colours: drop decoration, keep the words and the borders. */
  @media (forced-colors: active) {
    :root { --shadow: none; }
    .card, .switch, .pill { border: 1px solid CanvasText !important; }
    .dot { forced-color-adjust: none; }
  }

  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
    display: flex;
    justify-content: center;
    align-items: flex-start;
  }
  .wrap { width: 100%; max-width: 880px; padding: 28px 20px 48px; }

  header { display: flex; align-items: baseline; gap: 10px; margin-bottom: 4px; }
  h1 { font-size: 18px; letter-spacing: -.015em; margin: 0; font-weight: 650; }
  .tag {
    font-size: 10.5px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase;
    color: var(--ink-3); border: 1px solid var(--line); border-radius: 999px; padding: 2px 8px;
  }
  .sub { color: var(--ink-2); font-size: 12.5px; margin: 0 0 22px; }

  .grid { display: grid; grid-template-columns: 1fr; gap: 14px; }
  @media (min-width: 720px) {
    .grid { grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr); align-items: start; }
    .span { grid-column: 1 / -1; }
  }

  .card {
    background: var(--panel); border-radius: var(--r); box-shadow: var(--shadow);
    padding: 18px 20px; border: 1px solid var(--line);
  }
  .card h2 {
    font-size: 11px; font-weight: 650; letter-spacing: .07em; text-transform: uppercase;
    color: var(--ink-3); margin: 0 0 14px;
  }

  /* --- primary: line state --- */
  .state-row { display: flex; align-items: center; gap: 14px; }
  .orb {
    width: 42px; height: 42px; border-radius: 50%; flex: 0 0 auto; display: grid; place-items: center;
    background: var(--panel-2); border: 1px solid var(--line); transition: background .2s, box-shadow .2s;
  }
  .orb i { width: 11px; height: 11px; border-radius: 50%; background: var(--ink-3); transition: background .2s; }
  .orb.ok { background: var(--ok-soft); border-color: transparent; }
  .orb.ok i { background: var(--ok); box-shadow: 0 0 0 4px var(--ok-soft); }
  .orb.warn { background: var(--warn-soft); border-color: transparent; }
  .orb.warn i { background: var(--warn); }
  .orb.bad { background: var(--bad-soft); border-color: transparent; }
  .orb.bad i { background: var(--bad); box-shadow: 0 0 0 4px var(--bad-soft); }

  .state-text { min-width: 0; flex: 1; }
  #state { font-size: 16px; font-weight: 650; letter-spacing: -.01em; display: block; }
  #hint { color: var(--ink-2); font-size: 12.5px; margin-top: 1px; }

  .switch {
    position: relative; width: 54px; height: 31px; border-radius: 999px; flex: 0 0 auto;
    background: var(--panel-2); border: 1px solid var(--line); cursor: pointer;
    transition: background .18s, border-color .18s; padding: 0;
  }
  .switch::after {
    content: ""; position: absolute; top: 3px; left: 3px; width: 23px; height: 23px;
    border-radius: 50%; background: #fff; box-shadow: 0 1px 3px rgba(0, 0, 0, .3);
    transition: transform .18s;
  }
  .switch[aria-checked="true"] { background: var(--ok); border-color: transparent; }
  .switch[aria-checked="true"]::after { transform: translateX(23px); }
  .switch:disabled { opacity: .55; cursor: progress; }
  .switch:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }

  .banner { margin-top: 14px; padding: 11px 13px; border-radius: 10px; font-size: 12.5px; display: none; }
  .banner.show { display: block; }
  .banner.bad { background: var(--bad-soft); color: var(--bad); }
  .banner.warn { background: var(--warn-soft); color: var(--warn); }
  .banner.ok { background: var(--ok-soft); color: var(--ok); }

  /* --- latency sparkline --- */
  .spark-head { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 10px; }
  .spark-head h2 { margin: 0; }
  #ms-now { font-family: var(--mono); font-size: 13px; color: var(--ink); font-weight: 600; }
  #ms-now span { color: var(--ink-3); font-weight: 400; }
  .spark { width: 100%; height: 56px; display: block; overflow: visible; }
  .spark .area { fill: var(--accent-soft); stroke: none; }
  .spark .line { fill: none; stroke: var(--accent); stroke-width: 1.75; stroke-linejoin: round; stroke-linecap: round; }
  .spark .base { stroke: var(--line); stroke-width: 1; }
  .spark-empty { color: var(--ink-3); font-size: 12px; padding: 14px 0 4px; }

  /* --- detail rows --- */
  .rows { display: grid; gap: 1px; }
  .row {
    display: flex; align-items: baseline; justify-content: space-between; gap: 16px;
    padding: 9px 0; border-bottom: 1px solid var(--line);
  }
  .row:last-child { border-bottom: 0; }
  .k { color: var(--ink-2); font-size: 12.5px; flex: 0 0 auto; }
  .v {
    font-variant-numeric: tabular-nums; font-weight: 500; font-size: 13px; text-align: right;
    min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .v.dim { color: var(--ink-3); font-weight: 400; }
  .v.mono { font-family: var(--mono); font-size: 12.5px; }

  .chip {
    display: inline-flex; align-items: center; gap: 6px; font-size: 11.5px; font-weight: 600;
    padding: 2px 9px; border-radius: 999px; background: var(--panel-2); color: var(--ink-2);
    border: 1px solid var(--line); white-space: nowrap;
  }
  .chip.ok { background: var(--ok-soft); color: var(--ok); border-color: transparent; }
  .chip.bad { background: var(--bad-soft); color: var(--bad); border-color: transparent; }
  .chip.warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }

  /* --- connect block --- */
  .connect { display: grid; gap: 10px; }
  .connect-row {
    display: flex; align-items: center; gap: 10px; background: var(--panel-2);
    border: 1px solid var(--line); border-radius: 10px; padding: 9px 11px;
  }
  .connect-row .label { font-size: 11px; color: var(--ink-3); flex: 0 0 auto; letter-spacing: .03em; }
  .connect-row code {
    font: 12px var(--mono); flex: 1; min-width: 0; overflow: hidden;
    text-overflow: ellipsis; white-space: nowrap; color: var(--ink);
  }
  .copy {
    flex: 0 0 auto; font: inherit; font-size: 11.5px; font-weight: 600; cursor: pointer;
    color: var(--ink-2); background: transparent; border: 1px solid var(--line);
    border-radius: 7px; padding: 4px 9px; transition: color .15s, border-color .15s;
  }
  .copy:hover { color: var(--ink); border-color: var(--ink-3); }
  .copy:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .copy.done { color: var(--ok); border-color: var(--ok); }
  .note { color: var(--ink-3); font-size: 11.5px; margin: 2px 0 0; }

  footer { margin-top: 22px; text-align: center; color: var(--ink-3); font-size: 11.5px; }
  footer kbd {
    font: 11px var(--mono); border: 1px solid var(--line); border-bottom-width: 2px;
    border-radius: 5px; padding: 1px 5px;
  }
  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0;
  }
  @media (prefers-reduced-motion: reduce) {
    * { transition: none !important; animation: none !important; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Tether</h1>
    <span class="tag">private line</span>
  </header>
  <p class="sub">Claude and GPT traffic, tunnelled to a shared node and sealed end to end.</p>

  <div class="grid">
    <section class="card" aria-labelledby="line-h">
      <h2 id="line-h" class="sr-only">Line state</h2>
      <div class="state-row">
        <div class="orb" id="orb" aria-hidden="true"><i></i></div>
        <div class="state-text">
          <span id="state" aria-live="polite">Checking…</span>
          <div id="hint">probing the shared line</div>
        </div>
        <button class="switch" id="sw" role="switch" aria-checked="false"
                aria-labelledby="state" aria-describedby="hint">
          <span class="sr-only">Turn the line on or off</span>
        </button>
      </div>
      <div class="banner" id="banner" role="status"></div>
    </section>

    <section class="card" aria-labelledby="lat-h">
      <div class="spark-head">
        <h2 id="lat-h">Probe latency</h2>
        <div id="ms-now">– <span>ms</span></div>
      </div>
      <svg class="spark" id="spark" viewBox="0 0 300 56" preserveAspectRatio="none"
           role="img" aria-labelledby="spark-desc">
        <title id="spark-desc">Latency of the most recent health probes</title>
        <line class="base" x1="0" y1="52" x2="300" y2="52"></line>
        <polygon class="area" id="spark-area" points=""></polygon>
        <polyline class="line" id="spark-line" points=""></polyline>
      </svg>
      <div class="spark-empty" id="spark-empty">Waiting for the first successful probe.</div>
    </section>

    <section class="card" aria-labelledby="detail-h">
      <h2 id="detail-h">Details</h2>
      <div class="rows">
        <div class="row"><span class="k">account</span><span class="v" id="email">–</span></div>
        <div class="row"><span class="k">node</span><span class="v" id="node">–</span></div>
        <div class="row"><span class="k">path</span><span class="v" id="path">–</span></div>
        <div class="row"><span class="k">direct access</span><span class="v" id="guard">–</span></div>
        <div class="row"><span class="k">in flight</span><span class="v" id="inflight">0</span></div>
        <div class="row"><span class="k">client version</span><span class="v" id="ver">–</span></div>
      </div>
    </section>

    <section class="card" aria-labelledby="conn-h">
      <h2 id="conn-h">Connect a tool</h2>
      <div class="connect">
        <div class="connect-row">
          <span class="label">ANTHROPIC</span>
          <code id="base-anthropic">http://127.0.0.1:8787</code>
          <button class="copy" data-copy="base-anthropic">Copy</button>
        </div>
        <div class="connect-row">
          <span class="label">OPENAI</span>
          <code id="base-openai">http://127.0.0.1:8787/v1</code>
          <button class="copy" data-copy="base-openai">Copy</button>
        </div>
        <p class="note">Point the tool's base URL at these addresses. The line stays on in the background.</p>
      </div>
    </section>

    <div class="span">
      <div class="banner" id="verbanner" role="status"></div>
    </div>
  </div>

  <footer>Press <kbd>R</kbd> to refresh · always on</footer>
</div>

<script>
const $ = id => document.getElementById(id);
let enabled = true, busy = false;
let history = [];        // {ms, path} for the sparkline
let lastStateKey = "";

function lineInfo(h) {
  // Prefer the four-level display status; fall back to the older three-level state so an older
  // gateway and a newer page still work together.
  const line = h.line || (h.state === "down" ? "syncing" : h.state === "healthy" ? "primary" : "syncing");
  const map = {
    off:       { text: "Off",       tone: "" },
    syncing:   { text: "Syncing",   tone: "warn" },
    degraded:  { text: "Degraded",  tone: "warn" },
    primary:   { text: "Primary",   tone: "ok" },
  };
  return map[line] || { text: "Standby", tone: "" };
}

function guardText(g) {
  if (!g) return { text: "unknown", cls: "dim" };
  if (g.unprotected) return { text: "unprotected", cls: "" , chip: "bad" };
  if (g.engaged) return { text: g.mode === "enforcing" ? "blocked" : "blocked (advisory)",
                          cls: "", chip: g.mode === "enforcing" ? "ok" : "warn" };
  return { text: "open", cls: "dim", chip: "" };
}

function render(h) {
  enabled = h.enabled;
  const info = lineInfo(h);
  const key = info.text + "|" + h.enabled + "|" + (h.last_path || "");
  if (key !== lastStateKey) { lastStateKey = key; }

  $("orb").className = "orb " + info.tone;
  $("state").textContent = info.text;
  $("hint").textContent = h.state === "down"
    ? "provider access is blocked until the line recovers"
    : info.text === "Degraded" ? "the line works, but through the relay rather than a direct path"
    : info.text === "Primary"  ? "requests are tunnelled to the shared node"
    : h.enabled ? "probing the shared line" : "switched off";
  $("sw").setAttribute("aria-checked", String(!!h.enabled));
  $("sw").disabled = busy;

  $("email").textContent = h.email || "–";
  $("node").textContent = h.node || "auto";
  $("path").textContent = h.last_path || "–";
  $("path").className = "v mono" + (h.last_path ? "" : " dim");
  $("inflight").textContent = h.inflight != null ? h.inflight : 0;

  const g = guardText(h.guard);
  const gEl = $("guard");
  gEl.innerHTML = "";
  const chip = document.createElement("span");
  chip.className = "chip " + (g.chip || "");
  chip.textContent = g.text;
  gEl.appendChild(chip);

  const b = $("banner");
  if (h.guard && h.guard.unprotected) {
    b.className = "banner show bad";
    b.textContent = "Guard could not install the block: reconnects are unprotected. Run as root.";
  } else if (h.state === "down" && h.last_error) {
    b.className = "banner show bad";
    b.textContent = "Line down: " + h.last_error;
  } else if (h.guard && h.guard.mode === "advisory" && h.enabled) {
    b.className = "banner show warn";
    b.textContent = "Guard is advisory (needs root). Requests still fail closed at the gateway.";
  } else { b.className = "banner"; b.textContent = ""; }

  if (h.last_probe_ms != null) {
    const last = history[history.length - 1];
    // One sample per distinct probe, not one per poll, or a 4s poll would flatten the curve.
    if (!last || last.ms !== h.last_probe_ms || last.path !== (h.last_path || "")) {
      history.push({ ms: h.last_probe_ms, path: h.last_path || "" });
      if (history.length > 40) history.shift();
    }
    $("ms-now").innerHTML = h.last_probe_ms + ' <span>ms</span>';
    drawSpark();
  }
}

function drawSpark() {
  const line = $("spark-line"), area = $("spark-area"), empty = $("spark-empty");
  if (history.length < 2) { line.setAttribute("points", ""); area.setAttribute("points", ""); return; }
  empty.style.display = "none";
  const W = 300, H = 56, pad = 4;
  const vals = history.map(p => p.ms);
  const min = Math.min(...vals), max = Math.max(...vals);
  const span = Math.max(1, max - min);
  const x = i => (i / (history.length - 1)) * W;
  // Give a flat series some breathing room instead of drawing it on the floor.
  const y = v => H - pad - ((v - min) / span) * (H - pad * 2);
  const pts = history.map((p, i) => x(i).toFixed(1) + "," + y(p.ms).toFixed(1));
  line.setAttribute("points", pts.join(" "));
  area.setAttribute("points", "0," + (H - pad) + " " + pts.join(" ") + " " + W + "," + (H - pad));
}

// The status card is a separate document from /link: it carries the version policy, which only
// changes when a client sends a request. Polling it separately keeps the link switch snappy.
async function renderStatus() {
  try {
    const r = await fetch("/status");
    if (!r.ok) return;
    const s = await r.json();
    if (s.email) $("email").textContent = s.email;
    if (s.node) $("node").textContent = s.node;
    const held = (s.claude_held_versions || []);
    const newest = held.map(n => n.version).sort((a, b) => {
      const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
      for (let i = 0; i < 3; i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pb[i] || 0) - (pa[i] || 0); }
      return 0;
    })[0];
    const v = $("ver");
    v.textContent = newest ? newest : "supported";
    v.className = "v" + (newest ? " mono" : " dim");
    const vb = $("verbanner");
    if (newest) {
      vb.className = "banner show warn";
      vb.textContent = "Claude Code " + newest + " is newer than this Tether build was tested with. "
        + "It works for now, but hold the update until Tether catches up.";
    } else { vb.className = "banner"; vb.textContent = ""; }
  } catch (e) { /* gateway restarting */ }
}

async function poll() {
  try {
    const r = await fetch("/link");
    if (r.ok) render(await r.json());
  } catch (e) { /* gateway restarting */ }
}

$("sw").addEventListener("click", async () => {
  busy = true;
  $("sw").disabled = true;
  try {
    const r = await fetch("/link", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: !enabled })
    });
    if (r.ok) render(await r.json());
  } finally { busy = false; $("sw").disabled = false; }
});

for (const btn of document.querySelectorAll(".copy")) {
  btn.addEventListener("click", async () => {
    const text = $(btn.dataset.copy).textContent;
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      // Clipboard needs a secure context; fall back to selecting the text so the user can copy it.
      const r = document.createRange();
      r.selectNodeContents($(btn.dataset.copy));
      const sel = window.getSelection();
      sel.removeAllRanges(); sel.addRange(r);
    }
    btn.classList.add("done"); btn.textContent = "Copied";
    setTimeout(() => { btn.classList.remove("done"); btn.textContent = "Copy"; }, 1400);
  });
}

document.addEventListener("keydown", e => {
  if (e.key === "r" && !e.metaKey && !e.ctrlKey && !e.altKey) { poll(); renderStatus(); }
});

poll();
renderStatus();
setInterval(poll, 4000);
setInterval(renderStatus, 15000);
</script>
</body>
</html>"#;
