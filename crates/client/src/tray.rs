//! The control panel: a single embedded page served by the local gateway.
//!
//! The desktop builds wrap this in a window; the CLI serves it as-is. It deliberately has no build
//! step and no external assets, so the binary stays self contained and the page works offline.
//!
//! The page talks to the gateway's own `/link` and `/status` endpoints, which means the switch and
//! the status readout are the same code path the CLI uses — there is nothing to keep in sync.

/// The whole UI: one HTML document.
pub const DASHBOARD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Veil</title>
<style>
  :root { color-scheme: light dark; --ok:#1f9d55; --bad:#d93025; --warn:#b26a00; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
         background:#f6f7f9; color:#111; display:flex; justify-content:center; }
  @media (prefers-color-scheme:dark){ body{background:#16181d;color:#e8eaed;} .card{background:#1f2229!important;} }
  main { width:100%; max-width:560px; padding:28px 20px 40px; }
  h1 { font-size:19px; margin:0 0 4px; letter-spacing:-.01em; }
  .sub { color:#6b7280; font-size:12.5px; margin-bottom:22px; }
  .card { background:#fff; border-radius:14px; padding:20px; box-shadow:0 1px 2px rgba(0,0,0,.06),0 8px 24px -12px rgba(0,0,0,.15); }
  .row { display:flex; align-items:center; justify-content:space-between; padding:11px 0; border-bottom:1px solid rgba(128,128,128,.14); }
  .row:last-child { border-bottom:0; }
  .k { color:#6b7280; font-size:12.5px; }
  .v { font-variant-numeric:tabular-nums; font-weight:500; }
  .pill { display:inline-flex; align-items:center; gap:7px; font-weight:600; font-size:13px; }
  .dot { width:9px; height:9px; border-radius:50%; background:#9aa0a6; }
  .dot.ok { background:var(--ok); box-shadow:0 0 0 3px rgba(31,157,85,.18); }
  .dot.bad { background:var(--bad); box-shadow:0 0 0 3px rgba(217,48,37,.18); }
  .dot.warn { background:var(--warn); }
  .switch { position:relative; width:52px; height:30px; border-radius:15px; background:#c6c9ce; border:0; cursor:pointer; transition:background .18s; padding:0; }
  .switch[aria-checked="true"] { background:var(--ok); }
  .switch:disabled { opacity:.5; cursor:default; }
  .switch i { position:absolute; top:3px; left:3px; width:24px; height:24px; border-radius:50%; background:#fff; transition:transform .18s; box-shadow:0 1px 3px rgba(0,0,0,.25); }
  .switch[aria-checked="true"] i { transform:translateX(22px); }
  .banner { margin-top:14px; padding:12px 14px; border-radius:10px; font-size:12.5px; display:none; }
  .banner.show { display:block; }
  .banner.bad { background:rgba(217,48,37,.1); color:#a3231b; }
  .banner.ok { background:rgba(31,157,85,.1); color:#166b3a; }
  code { font:12px ui-monospace,SFMono-Regular,Menlo,monospace; background:rgba(128,128,128,.14); padding:2px 6px; border-radius:5px; }
  .foot { margin-top:16px; color:#6b7280; font-size:11.5px; text-align:center; }
</style>
</head>
<body>
<main>
  <h1>Veil</h1>
  <div class="sub">Private Claude / GPT line</div>

  <div class="card">
    <div class="row">
      <div>
        <div class="pill"><span class="dot" id="dot"></span><span id="state">checking…</span></div>
        <div class="k" id="hint">probing the shared line</div>
      </div>
      <button class="switch" id="sw" role="switch" aria-checked="false" aria-label="Veil link"><i></i></button>
    </div>
    <div class="banner" id="banner"></div>
  </div>

  <div class="card" style="margin-top:14px">
    <div class="row"><span class="k">account</span><span class="v" id="email">–</span></div>
    <div class="row"><span class="k">node</span><span class="v" id="node">–</span></div>
    <div class="row"><span class="k">path</span><span class="v" id="path">–</span></div>
    <div class="row"><span class="k">latency</span><span class="v" id="ms">–</span></div>
    <div class="row"><span class="k">direct access</span><span class="v" id="guard">–</span></div>
    <div class="row"><span class="k">client version</span><span class="v" id="ver">–</span></div>
  </div>

  <div class="banner" id="verbanner"></div>

  <div class="foot">
    Point your tool at <code id="base">http://127.0.0.1:8787</code> · always on
  </div>
</main>
<script>
const $ = id => document.getElementById(id);
let enabled = true, busy = false;

function render(h) {
  enabled = h.enabled;
  const down = h.state === "down";
  const ok = h.state === "healthy";
  // Prefer the four-level display status when the gateway provides it; fall back to the older
  // three-level state so an older gateway and a newer page still work together.
  const line = h.line || (down ? "syncing" : ok ? "primary" : "syncing");
  const lineText = { off: "Off", syncing: "Syncing", degraded: "Degraded", primary: "Primary" };
  $("dot").className = "dot " + (line === "syncing" ? "warn"
    : line === "primary" ? "ok"
    : line === "degraded" ? "warn" : "");
  $("state").textContent = lineText[line] || "Standby";
  $("hint").textContent = down
    ? "provider access is blocked until the line recovers"
    : line === "degraded" ? "the line works, but through the relay rather than a direct path"
    : ok ? "requests are tunnelled to the shared node"
         : (h.enabled ? "probing the shared line" : "switched off");
  $("sw").setAttribute("aria-checked", String(!!h.enabled));
  $("sw").disabled = busy;
  $("email").textContent = h.email || "–";
  $("node").textContent = h.node || "auto";
  $("path").textContent = h.last_path || "–";
  $("ms").textContent = h.last_probe_ms != null ? h.last_probe_ms + " ms" : "–";
  $("guard").textContent = h.guard && h.guard.engaged
    ? (h.guard.mode === "enforcing" ? "blocked" : "blocked (advisory)")
    : (h.guard && h.guard.unprotected ? "unprotected" : "open");
  const b = $("banner");
  if (h.guard && h.guard.unprotected) {
    b.className = "banner show bad";
    b.textContent = "Guard could not install the block: reconnects are unprotected. Run as root.";
  } else if (down && h.last_error) {
    b.className = "banner show bad";
    b.textContent = "Line down: " + h.last_error;
  } else if (h.guard && h.guard.mode === "advisory" && h.enabled) {
    b.className = "banner show ok";
    b.textContent = "Guard is advisory (needs root). Requests still fail closed at the gateway.";
  } else { b.className = "banner"; b.textContent = ""; }
}

// The status card is a separate document from /link: it carries the version policy, which only
// changes when a client sends a request. Polling it separately keeps the link switch snappy.
async function renderStatus() {
  try {
    const r = await fetch("/status");
    if (!r.ok) return;
    const s = await r.json();
    const held = (s.claude_held_versions || []);
    const newest = held.map(n => n.version).sort((a, b) => {
      const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
      for (let i = 0; i < 3; i++) { if ((pa[i]||0) !== (pb[i]||0)) return (pb[i]||0) - (pa[i]||0); }
      return 0;
    })[0];
    $("ver").textContent = newest ? newest + " (ahead)" : "supported";
    const vb = $("verbanner");
    if (newest) {
      vb.className = "banner show ok";
      vb.textContent = "Claude Code " + newest + " is newer than this Veil build was tested with. "
        + "It works for now, but hold the update until Veil catches up.";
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
      headers: {"content-type": "application/json"},
      body: JSON.stringify({enabled: !enabled})
    });
    if (r.ok) render(await r.json());
  } finally { busy = false; $("sw").disabled = false; }
});

poll();
renderStatus();
setInterval(poll, 4000);
setInterval(renderStatus, 15000);
</script>
</body>
</html>"#;
