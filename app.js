import { inject } from "@vercel/analytics";
import { analyze, mask, SCAM_TYPES, RULES_ADVICE } from "/rules.js";

// Initialize Vercel Web Analytics
inject();

const $ = (s) => document.querySelector(s);
const msg = $("#msg");
const views = { home: $("#home"), checking: $("#checking"), result: $("#result") };
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

const EXAMPLES = {
  bank: "BANK ALERT: Dear customer, your account has been RESTRICTED. Verify your BVN within 30 minutes to avoid permanent suspension: http://bit.ly/acct-verify",
  prize: "Congratulations! You have won N500,000 in our anniversary promo. Pay N5,000 processing fee to 0123456789 to claim your prize today.",
  job: "Hello Ada, earn N20,000 daily working from home. No experience needed. Pay a registration fee of N3,000 to start. Chat with HR on WhatsApp.",
  exam: "JAMB 2027: Upgrade your UTME score to 300+ before results are released. Pay N10,000 to our agent on 0909 123 4567.",
  otp: "Your OTP is 482913. It expires in 5 minutes. Do not share this code with anyone, including bank staff.",
};

const LEVEL = {
  high: { lvl: "High risk", h: "This is likely a scam", why: "What gave it away", todo: "What to do now", icon: "alert" },
  medium: { lvl: "Be careful", h: "Some warning signs", why: "What looks wrong", todo: "What to do now", icon: "alert" },
  low: { lvl: "Low risk", h: "This looks like a normal message", why: "Why it looks fine", todo: "Stay careful", icon: "check" },
  unsure: { lvl: "Not sure", h: "Kaveat can't tell from this", why: "", todo: "What you can do", icon: "help" },
};

const ICONS = {
  alert: '<path d="M12 3l10 18H2L12 3z"/><path d="M12 10v5M12 18.5v.01"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l3 3 5-6"/>',
  help: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7M12 17v.01"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  phone: '<path d="M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2"/>',
  arrow: '<circle cx="12" cy="12" r="9"/><path d="M10 8l4 4-4 4"/>',
};
const svg = (name, cls = "") => `<svg viewBox="0 0 24 24" width="20" height="20" class="ic ${cls}" aria-hidden="true">${ICONS[name]}</svg>`;
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/* ---------- views ---------- */
function show(name, focus) {
  for (const [k, el] of Object.entries(views)) el.hidden = k !== name;
  scrollTo(0, 0);
  if (focus) focus.focus({ preventScroll: true });
  deck.setActive(name === "home");
}

/* ---------- highlighting ---------- */
// Find a quote (from the rules or the AI) in the original message.
function locate(text, quote) {
  if (!quote) return null;
  const parts = String(quote).split(/\[(?:PHONE|ACCOUNT|NAME|EMAIL|CARD|CODE|NUMBER)\]/)
    .map((p) => p.trim().split(/\s+/).filter(Boolean).map(escRe).join("\\s+"))
    .filter(Boolean);
  if (!parts.length || parts.join("").length < 2) return null;
  const m = new RegExp(parts.join("[\\s\\S]{1,40}?"), "i").exec(text);
  if (!m || m[0].length > 160) return null;
  return [m.index, m.index + m[0].length];
}

// items: [{text, quote}] -> numbered spans that don't overlap, in reading order
function spansFor(text, items) {
  const taken = [];
  items.forEach((it, i) => {
    const at = locate(text, it.quote);
    if (at && !taken.some((t) => at[0] < t.end && at[1] > t.start)) taken.push({ start: at[0], end: at[1], item: i });
  });
  taken.sort((a, b) => a.start - b.start);
  taken.forEach((t, n) => (t.n = n + 1));
  return taken;
}

function paint(text, spans, { numbers = true, cls = "" } = {}) {
  let html = "", pos = 0;
  spans.forEach((s, i) => {
    const d = `style="--d:${(0.35 + i * 0.5).toFixed(2)}s"`;
    html += esc(text.slice(pos, s.start));
    html += `<mark class="${cls}" ${d}>${esc(text.slice(s.start, s.end))}</mark>`;
    if (numbers) html += `<span class="num" ${d.replace(/([\d.]+)s/, (m, x) => (+x + 0.45).toFixed(2) + "s")} aria-hidden="true">${s.n}</span>`;
    pos = s.end;
  });
  return html + esc(text.slice(pos));
}

/* ---------- checking ---------- */
let ctrl = null;

async function check() {
  const text = msg.value.trim();
  if (!text) { $("#hint").hidden = false; msg.focus(); return; }
  $("#hint").hidden = true;

  const local = analyze(text);
  const quick = {
    risk: local.risk, scam_type: local.scam_type, scam_label: SCAM_TYPES[local.scam_type], summary: null,
    red_flags: local.flags.map((f) => ({ text: f.text, quote: f.quote })), safe_signs: local.safe,
    advice: RULES_ADVICE[local.risk], masked: mask(text), source: "rules",
  };

  const spans = spansFor(text, quick.red_flags);
  $("#cbubble").innerHTML = paint(text, spans, { numbers: false });
  const n = local.flags.length;
  $("#found").textContent = n ? `Found ${n} so far` : "None found so far";
  show("checking", $("#checking h1"));
  history.pushState({ v: "checking" }, "");

  ctrl = new AbortController();
  const mine = ctrl;
  const timer = setTimeout(() => mine.abort(), 30000);
  let r = quick;
  if (navigator.onLine !== false) {
    try {
      const res = await fetch("/api/check", {
        method: "POST", signal: mine.signal,
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }),
      });
      if (res.ok) r = await res.json();
    } catch { /* offline, timeout or cancelled: keep the quick result */ }
  }
  clearTimeout(timer);
  if (mine !== ctrl || mine.cancelled) return; // user cancelled
  ctrl = null;
  render(text, r);
  history.replaceState({ v: "result" }, "");
}

function cancel() { history.back(); } // popstate stops the check and shows home

/* ---------- result ---------- */
let last = null;

function adviceIcon(a) {
  if (/already (?:shared|sent|paid|gave)|have (?:shared|sent|paid)|lost/i.test(a)) return svg("alert", "red");
  if (/link|tap|click|reply|install|download/i.test(a)) return svg("ban");
  if (/call|contact|phone|number|bank|official/i.test(a)) return svg("phone");
  return svg("arrow");
}

function render(text, r) {
  last = r;
  const L = LEVEL[r.risk] || LEVEL.unsure;
  const v = $("#verdict");
  v.className = `verdict ${r.risk}`;
  $("#v-lvl").innerHTML = svg(L.icon) + esc(L.lvl);
  $("#v-h").textContent = L.h;
  const label = r.scam_label || SCAM_TYPES[r.scam_type] || "";
  $("#v-p").textContent = r.summary || (r.risk === "high" || r.risk === "medium" ? `${label}.` : r.risk === "low" ? "No common scam signs found." : "There isn't enough here to judge.");

  const good = r.risk === "low";
  const items = good ? r.safe_signs || [] : r.risk === "unsure" ? [] : r.red_flags || [];
  const spans = spansFor(text, items);
  $("#why").hidden = !items.length;
  $("#why-h").textContent = L.why;
  const bubble = $("#rbubble");
  bubble.innerHTML = paint(text, spans, { numbers: !good, cls: good ? "ok" : "" });
  bubble.classList.toggle("sweep", !reduceMotion);

  // reasons: the ones marked in the message first, in reading order, then the rest
  const byItem = new Map(spans.map((s) => [s.item, s.n]));
  const order = items.map((it, i) => ({ it, n: byItem.get(i) })).sort((a, b) => (a.n ?? 99) - (b.n ?? 99));
  $("#reasons").innerHTML = order.map(({ it, n }) =>
    `<li><span class="n ${good ? "g" : n ? "" : "b"}" aria-hidden="true">${good ? "✓" : n ?? "•"}</span><span>${esc(it.text)}</span></li>`).join("");

  const advice = r.advice?.length ? r.advice : RULES_ADVICE[r.risk] || [];
  $("#todo-h").textContent = L.todo;
  $("#todo").innerHTML = advice.map((a) => `<li>${adviceIcon(a)}<span>${esc(a)}</span></li>`).join("");

  $("#warn").hidden = !(r.risk === "high" || r.risk === "medium");
  $("#toast").hidden = true;
  $("#masked").textContent = r.masked || mask(text);
  $("#source").textContent = (r.source === "ai"
    ? "Checked with red-flag rules and an AI model."
    : "Quick check with red-flag rules only, because the AI couldn't be reached. This may be less accurate.")
    + " Kaveat can be wrong. When money is involved, confirm with the organisation using contact details you find yourself.";
  show("result", v);
}

async function warn() {
  const label = (last?.scam_label || "a scam").toLowerCase();
  const text = `Heads up: I got a message that looks like ${label === "possible scam" ? "a scam" : label}. Never share your OTP, PIN or BVN, and never pay a fee to claim a prize, job or loan. You can check suspicious messages with Kaveat: ${location.origin}`;
  try {
    if (navigator.share) { await navigator.share({ title: "Scam warning", text }); return; }
    await navigator.clipboard.writeText(text);
    const t = $("#toast"); t.textContent = "Warning copied. Paste it into WhatsApp or SMS."; t.hidden = false;
  } catch { /* share sheet closed */ }
}

/* ---------- carousel: FTC scam videos ---------- */
// Videos load only when the slideshow is on screen, play muted, and move to the next slide when one ends.
const deck = (() => {
  const root = $("#deck");
  const slides = [...root.querySelectorAll(".slide")];
  const vids = slides.map((s) => s.querySelector("video"));
  const dots = $("#dots");
  const saveData = !!navigator.connection?.saveData;
  let i = 0, active = true, seen = false, auto = !reduceMotion && !saveData, failTimer = null;

  slides.forEach((_, k) => {
    const b = document.createElement("button");
    b.type = "button"; b.className = "dot"; b.setAttribute("aria-label", `Go to slide ${k + 1}`);
    b.addEventListener("click", () => go(k, true));
    dots.append(b);
  });

  vids.forEach((v, k) => {
    v.addEventListener("ended", () => { if (auto && k === i) go(i + 1); });
    v.addEventListener("error", () => fail(k));
    v.addEventListener("play", () => { if (k !== i) v.pause(); });
  });

  function fail(k) {
    vids[k].closest(".vid").classList.add("failed");
    if (auto && k === i) { clearTimeout(failTimer); failTimer = setTimeout(() => go(i + 1), 8000); }
  }

  function sync() {
    clearTimeout(failTimer);
    vids.forEach((v, k) => { if (k !== i && !v.paused) v.pause(); });
    if (!active || !seen || document.hidden) { vids[i].pause(); return; }
    const v = vids[i];
    if (!v.src) { v.src = v.dataset.src; v.load(); }
    if (v.closest(".vid").classList.contains("failed")) { fail(i); return; }
    if (auto || v.dataset.chosen) v.play().catch(() => {});
  }

  function go(k, byUser) {
    i = (k + slides.length) % slides.length;
    slides.forEach((s, n) => { s.classList.toggle("on", n === i); s.inert = n !== i; s.setAttribute("aria-hidden", n !== i); });
    [...dots.children].forEach((d, n) => d.setAttribute("aria-current", n === i));
    if (byUser) { auto = false; vids[i].dataset.chosen = "1"; }
    sync();
  }

  $("#prev").addEventListener("click", () => go(i - 1, true));
  $("#next").addEventListener("click", () => go(i + 1, true));
  let x0 = null;
  root.addEventListener("touchstart", (e) => { x0 = e.target.closest("video") ? null : e.touches[0].clientX; }, { passive: true });
  root.addEventListener("touchend", (e) => {
    if (x0 === null) return;
    const dx = e.changedTouches[0].clientX - x0; x0 = null;
    if (Math.abs(dx) > 40) go(i + (dx < 0 ? 1 : -1), true);
  });
  document.addEventListener("visibilitychange", sync);
  if ("IntersectionObserver" in window) {
    new IntersectionObserver(([e]) => { seen = e.isIntersecting; sync(); }, { threshold: 0.4 }).observe(root);
  } else { seen = true; }
  go(0);
  return { setActive(on) { active = on; sync(); } };
})();

/* ---------- wiring ---------- */
$("#check").addEventListener("click", check);
$("#cancel").addEventListener("click", cancel);
$("#back").addEventListener("click", () => history.back());
$("#again").addEventListener("click", () => { msg.value = ""; history.back(); });
$("#warn").addEventListener("click", warn);
msg.addEventListener("input", () => { $("#hint").hidden = true; });
$("#paste").addEventListener("click", async () => {
  try { msg.value = await navigator.clipboard.readText(); $("#hint").hidden = true; }
  catch { $("#hint").textContent = "Long-press the box and choose Paste."; $("#hint").hidden = false; }
  msg.focus();
});
document.querySelectorAll("[data-ex]").forEach((b) => b.addEventListener("click", () => { msg.value = EXAMPLES[b.dataset.ex]; check(); }));

// Android back button / browser back: return to the home screen
history.replaceState({ v: "home" }, "");
addEventListener("popstate", () => {
  if (ctrl) { ctrl.cancelled = true; ctrl.abort(); ctrl = null; }
  show("home");
});

// A message shared into Kaveat from another app (Web Share Target)
const params = new URLSearchParams(location.search);
const shared = [params.get("title"), params.get("text"), params.get("url")].filter(Boolean).join("\n").trim();
if (shared) {
  msg.value = shared;
  history.replaceState({ v: "home" }, "", "/");
  check();
}

// Install prompt (Android / Chrome)
let deferred;
addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); deferred = e; $("#install").hidden = false; });
$("#install").addEventListener("click", async () => { if (!deferred) return; deferred.prompt(); await deferred.userChoice; deferred = null; $("#install").hidden = true; });
if (matchMedia("(display-mode: standalone)").matches) $("#sharetip").textContent = "Got it on WhatsApp? Long-press the message, tap Share, then choose Kaveat.";

if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
