// ScamShield frontend — vanilla JS, talks to the Flask REST API
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
const LEVEL_COLOR = { high: "#ff3b2f", medium: "#ffc21a", low: "#2fe08a" };

const SAMPLES = {
  scam: "Dear customer your SBI account will be BLOCKED today. Update your KYC immediately: http://sbi-kyc-update.in/a8f2k or call 9876501234",
  safe: "482913 is your OTP for txn of Rs 1,250 at AMAZON. Valid 5 mins. Do NOT share with anyone. -HDFC Bank",
  sus: "Hi I am Priya from Amazon HR. Part time job, earn Rs 3000-8000 daily by liking YouTube videos. WhatsApp 9123456780",
};

const LIBRARY = [
  { e: "🏦", t: "KYC / Account Block", bait: "Your SBI account will be blocked today. Update KYC: bit.ly/…", d: "Fake links steal net-banking logins or make you install screen-sharing apps.", r: "Banks never send KYC links by SMS." },
  { e: "👮", t: "Digital Arrest", bait: "This is CBI. Your Aadhaar is linked to a drugs parcel. Stay on video call.", d: "Fake officers keep you on a video call for hours and pressure you to 'settle' by transferring money.", r: "No agency in India arrests anyone over a video call." },
  { e: "💼", t: "Task / Job Scam", bait: "Earn ₹5000 daily by liking YouTube videos. WhatsApp HR.", d: "First tasks pay small amounts to build trust, then you're asked to 'deposit' larger sums that vanish.", r: "Real jobs never ask you to pay to work." },
  { e: "⚡", t: "Electricity Bill", bait: "Your power will be disconnected at 9:30 PM. Call officer 98XXXXXXXX", d: "The 'officer' asks you to install an app or pay a small fee — and drains your account.", r: "Discoms don't text from personal mobile numbers." },
  { e: "🎰", t: "Lottery / KBC", bait: "Congratulations! You won ₹25 lakh in KBC lucky draw.", d: "You're asked to pay 'tax' or 'processing fees' to release a prize that doesn't exist.", r: "You can't win a contest you never entered." },
  { e: "📦", t: "Courier / Customs", bait: "Your FedEx parcel is held at customs. Pay ₹1,850 to release.", d: "Small redelivery or customs fees are used to steal your card details.", r: "Check tracking only on the courier's official site." },
  { e: "💸", t: "UPI 'Sent by Mistake'", bait: "I sent ₹2000 by mistake, please accept my collect request.", d: "Entering your UPI PIN SENDS money — it never receives it.", r: "You never need a PIN to receive money." },
  { e: "📈", t: "Investment / Crypto", bait: "Join our VIP group — guaranteed 300% returns in 30 days!", d: "Fake trading apps show fake profits until you try to withdraw.", r: "Guaranteed returns = guaranteed scam." },
];

// ---------------- helpers
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); setTimeout(() => t.classList.remove("show"), 2600); }
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong");
  return data;
}

async function withLoading(btn, fn) {
  const label = btn.innerHTML;
  btn.classList.add("loading"); btn.innerHTML = "SCANNING…";
  try { await fn(); } catch (e) { toast(e.message); } finally { btn.classList.remove("loading"); btn.innerHTML = label; }
}

// ---------------- tabs
$$(".tab").forEach((tab) => tab.addEventListener("click", () => {
  $$(".tab").forEach((t) => t.classList.remove("active"));
  $$(".pane").forEach((p) => p.classList.remove("active"));
  tab.classList.add("active");
  $("#form-" + tab.dataset.tab).classList.add("active");
}));
$$(".chip").forEach((c) => c.addEventListener("click", () => { $("#msg").value = SAMPLES[c.dataset.sample]; }));

// ---------------- render result
// highlight suspicious phrases: collect match ranges on raw text, merge overlaps, then escape
function markUp(text, phrases) {
  const spans = [];
  phrases.forEach((p) => {
    const re = new RegExp(reEsc(p), "gi"); let m;
    while ((m = re.exec(text)) && p) { spans.push([m.index, m.index + m[0].length]); if (!m[0].length) break; }
  });
  spans.sort((a, b) => a[0] - b[0]);
  const merged = [];
  spans.forEach((s) => { const last = merged[merged.length - 1]; if (last && s[0] <= last[1]) last[1] = Math.max(last[1], s[1]); else merged.push([...s]); });
  let out = "", i = 0;
  merged.forEach(([a, b]) => { out += esc(text.slice(i, a)) + "<mark>" + esc(text.slice(a, b)) + "</mark>"; i = b; });
  return out + esc(text.slice(i));
}

function renderGauge(score, level) {
  const r = $("#result");
  r.style.setProperty("--lvl", LEVEL_COLOR[level]);
  $(".verdict-card").style.setProperty("--lvl", LEVEL_COLOR[level]);
  $("#g-fill").style.strokeDashoffset = 252;
  requestAnimationFrame(() => requestAnimationFrame(() => { $("#g-fill").style.strokeDashoffset = 252 - (252 * score) / 100; }));
  let n = 0; const step = Math.max(1, Math.ceil(score / 40));
  const iv = setInterval(() => { n = Math.min(score, n + step); $("#score").textContent = n; if (n >= score) clearInterval(iv); }, 25);
  const stamp = $("#stamp"); stamp.style.animation = "none"; stamp.offsetHeight; stamp.style.animation = "";
}

function showResult(d) {
  $("#result").classList.remove("hidden");
  renderGauge(d.risk_score, d.level);
  $("#stamp").textContent = d.verdict;
  $("#category").textContent = d.level === "low" ? "✅ No strong scam signals found" : "Type: " + d.category;
  $("#meta").textContent = `AI model: ${Math.round(d.ml_probability * 100)}% · red-flag rules: ${Math.round(d.rule_score * 100)}%`;

  $("#flags").innerHTML = d.red_flags.length
    ? d.red_flags.map((f) => `<li><b>${esc(f.name)}</b><span>${esc(f.reason)}</span></li>`).join("")
    : `<li class="none"><b>No red flags</b><span>None of our scam patterns matched this message.</span></li>`;

  $("#marked").innerHTML = markUp(d.analyzed_text, d.highlights);

  $("#links").innerHTML = d.links.map((l) => `<div class="link-item">🔗 <code>${esc(l.domain)}</code><br/>${
    l.issues.length ? l.issues.map((i) => "• " + esc(i)).join("<br/>") : "No structural issues found"}</div>`).join("");

  $("#advice").innerHTML = d.advice.map((a) => `<li>${esc(a)}</li>`).join("");
  $("#share-btn").onclick = () => {
    const txt = `⚠️ ScamShield check: "${d.verdict}" (risk ${d.risk_score}/100)\nType: ${d.category}\nRed flags: ${d.red_flags.map((f) => f.name).join(", ") || "none"}\nNever share OTP/UPI PIN. Report fraud: 1930 / cybercrime.gov.in`;
    navigator.clipboard.writeText(txt).then(() => toast("Warning copied — paste it in your family group 👀"));
  };
  $("#result").scrollIntoView({ behavior: "smooth", block: "start" });
  loadDashboard();
}

function showLinkResult(d) {
  showResult({
    risk_score: d.risk_score, level: d.level,
    verdict: d.level === "high" ? "Dangerous link" : d.level === "medium" ? "Suspicious link" : "Looks okay",
    category: d.level === "low" ? "Not a scam" : "Suspicious link", ml_probability: 0, rule_score: d.risk_score / 100,
    red_flags: [...(d.reported ? [{ name: "Reported by the community", reason: `Reported ${d.reported} time(s) by ScamShield users.` }] : []),
      ...d.issues.map((i) => ({ name: "Link issue", reason: i }))],
    highlights: [], links: [d], analyzed_text: d.url,
    advice: d.level === "low" ? ["Structure looks normal — still only enter details on sites you opened yourself."]
      : ["Don't open this link.", "Type the official website address yourself instead.", "Report it below so others are warned."],
  });
  $("#meta").textContent = "Link structure analysis (the link is never opened)";
}

// ---------------- forms
$("#form-text").addEventListener("submit", (e) => {
  e.preventDefault();
  withLoading(e.submitter, async () => showResult(await api("/api/analyze", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: $("#msg").value }) })));
});

const drop = $("#drop"), fileIn = $("#img");
fileIn.addEventListener("change", () => previewFile(fileIn.files[0]));
["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
drop.addEventListener("drop", (e) => { e.preventDefault(); fileIn.files = e.dataTransfer.files; previewFile(fileIn.files[0]); });
function previewFile(f) { if (!f) return; const img = $("#preview"); img.src = URL.createObjectURL(f); img.style.display = "block"; }

$("#form-image").addEventListener("submit", (e) => {
  e.preventDefault();
  if (!fileIn.files[0]) return toast("Upload a screenshot first");
  const fd = new FormData(); fd.append("image", fileIn.files[0]);
  withLoading(e.submitter, async () => showResult(await api("/api/analyze-image", { method: "POST", body: fd })));
});

$("#form-link").addEventListener("submit", (e) => {
  e.preventDefault();
  withLoading(e.submitter, async () => showLinkResult(await api("/api/check-link", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: $("#url").value }) })));
});

$$("input[name=kind]").forEach((r) => r.addEventListener("change", () => {
  $("#rep-value").placeholder = r.value === "phone" ? "9876543210" : "fake-bank-site.xyz";
}));
$("#form-report").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const d = await api("/api/report", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind: $("input[name=kind]:checked").value, value: $("#rep-value").value, note: $("#rep-note").value }) });
    $("#rep-msg").textContent = `✔ Reported ${d.value}. Total reports: ${d.count}. Thanks for protecting others!`;
    e.target.reset(); loadDashboard();
  } catch (err) { $("#rep-msg").textContent = "✖ " + err.message; }
});

// ---------------- library
$("#cards").innerHTML = LIBRARY.map((c) => `<article class="card"><div class="emoji">${c.e}</div><h4>${c.t}</h4>
  <div class="bait">"${esc(c.bait)}"</div><p>${c.d}</p><p class="rule">→ ${c.r}</p></article>`).join("");

// ---------------- dashboard
async function loadDashboard() {
  try {
    const [s, h] = await Promise.all([api("/api/stats"), api("/api/history?limit=12")]);
    $("#st-total").textContent = s.total_scans;
    $("#st-high").textContent = s.by_level.high || 0;
    $("#st-med").textContent = s.by_level.medium || 0;
    $("#st-rep").textContent = s.total_reports;
    const max = Math.max(1, ...s.by_category.map((c) => c.n));
    $("#bars").innerHTML = s.by_category.length ? s.by_category.map((c) => `<div class="bar-row"><span>${esc(c.category)}</span>
      <div class="bar"><i style="width:${(100 * c.n) / max}%"></i></div><b>${c.n}</b></div>`).join("") : `<p class="empty">Scan something to see data here.</p>`;
    $("#hist").innerHTML = h.length ? h.map((r) => `<tr><td>${esc(r.created_at.slice(5, 16))}</td><td>${esc(r.source)}</td>
      <td title="${esc(r.preview)}">${esc(r.preview)}</td><td><span class="pill ${r.level}">${r.risk_score}</span></td><td>${esc(r.category)}</td></tr>`).join("")
      : `<tr><td colspan="5" class="empty">No scans yet.</td></tr>`;
  } catch (e) { /* dashboard is non-critical */ }
}
async function loadModelInfo() {
  try {
    const m = await api("/api/model-info");
    const sel = m.models[m.selected_model], hy = m.hybrid_realworld_holdout;
    const kv = (k, v) => `<div class="kv"><span>${k}</span><b>${v}</b></div>`;
    $("#model-info").innerHTML = kv("Engine", "Hybrid: ML + red-flag rules") + kv("ML model", m.selected_model) +
      kv("Features", "TF-IDF word + char n-grams") + kv("Training messages", m.dataset_size.toLocaleString("en-IN")) +
      kv("Test accuracy (ML)", (sel.accuracy * 100).toFixed(1) + "%") + kv("Test F1 (ML)", (sel.f1 * 100).toFixed(1) + "%") +
      (hy ? kv("Real-world hold-out F1 (hybrid)", (hy.f1 * 100).toFixed(1) + "%") : "");
  } catch (e) { $("#model-info").textContent = "Model info unavailable"; }
}
$("#clear-hist").addEventListener("click", async () => { await api("/api/history", { method: "DELETE" }); loadDashboard(); toast("History cleared"); });

loadDashboard(); loadModelInfo();
