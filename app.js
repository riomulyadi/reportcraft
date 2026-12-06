import {
  SAMPLE_CLEAN_DRAFT,
  SAMPLE_RAW_HTTP,
  SAMPLE_SLOP_DRAFT,
  auditDraft,
  buildReportMarkdown,
  httpToCurl,
  sanitizeText,
} from "./engine.js";

const COPY = {
  id: {
    privacyNote: "100% lokal di browser, nol request keluar",
    tabs: {
      sanitize: "Sanitasi HTTP",
      audit: "Audit Draf",
      build: "Susun Laporan",
    },
    headers: {
      sanitize: {
        title: "Sanitasi HTTP & cURL",
        desc: "Tempel request/response mentah dari Burp Suite. Seluruh JWT, Bearer token, Cookie, API key, dan PII disensor otomatis secara lokal di browser.",
      },
      audit: {
        title: "Pre-Triage Anti-Slop Auditor",
        desc: "Uji draf laporan terhadap pola AI slop, jebakan false positive Web/API, bukti dua akun, dan kebocoran kredensial sebelum klik Submit.",
      },
      build: {
        title: "Generator Laporan Anti-Slop (5 Platform)",
        desc: "Susun laporan ringkas siap triage untuk HackerOne, Google VRP, MSRC, Apple, atau VDP Indonesia dengan sanitasi otomatis.",
      },
    },
    emptySanitize: "Tempel raw HTTP request/response atau klik Muat contoh HTTP untuk melihat hasil sanitasi dan konversi cURL.",
    emptyAudit: "Tempel draf laporan di sisi kiri atau muat salah satu contoh (Slop vs. Bersih) untuk menjalankan audit pre-triage.",
    copied: "Disalin ke clipboard.",
    cleared: "Input dikosongkan.",
    autoRedacted: "Rahasia terdeteksi telah disensor otomatis di editor.",
    sentToAudit: "Laporan dikirim ke tab Audit Draf untuk pemeriksaan akhir.",
  },
  en: {
    privacyNote: "100% client-side, zero network egress",
    tabs: {
      sanitize: "Sanitize HTTP",
      audit: "Audit Draft",
      build: "Build Report",
    },
    headers: {
      sanitize: {
        title: "HTTP & cURL Sanitizer",
        desc: "Paste raw Burp Suite requests or responses. JWTs, Bearer tokens, Cookies, API keys, and emails are redacted strictly inside your browser.",
      },
      audit: {
        title: "Pre-Triage Anti-Slop Auditor",
        desc: "Screen draft reports for AI-slop filler, Web/API false-positive traps, missing Two-Account proof, and unredacted secrets before submitting.",
      },
      build: {
        title: "Anti-Slop Report Builder (5 Platforms)",
        desc: "Compose deterministic, triager-ready Markdown reports for HackerOne, Google VRP, MSRC, Apple, or Indonesia VDP with automatic HTTP redaction.",
      },
    },
    emptySanitize: "Paste a raw HTTP request/response or load the sample HTTP block to inspect automatic redaction and cURL conversion.",
    emptyAudit: "Paste a draft report on the left or load a sample (Slop vs. Clean) to run the pre-triage audit.",
    copied: "Copied to clipboard.",
    cleared: "Input cleared.",
    autoRedacted: "Detected credentials were redacted automatically inside the editor.",
    sentToAudit: "Report sent to Audit Draft for final verification.",
  },
};

const state = {
  tab: "sanitize",
  platform: "hackerone",
  lang: "id",
  undoBuffer: { sanitize: null, audit: null },
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function readUrlState() {
  const params = new URLSearchParams(window.location.search);
  const t = params.get("tab");
  const p = params.get("platform");
  const l = params.get("lang");
  if (["sanitize", "audit", "build"].includes(t)) state.tab = t;
  if (["hackerone", "google", "msrc", "apple", "vdp-id", "generic"].includes(p)) state.platform = p;
  if (["id", "en"].includes(l)) state.lang = l;
}

function writeUrlState() {
  const params = new URLSearchParams();
  params.set("tab", state.tab);
  params.set("platform", state.platform);
  params.set("lang", state.lang);
  const nextUrl = `${window.location.pathname}?${params.toString()}`;
  window.history.replaceState(null, "", nextUrl);
}

function showNotice(targetId, message, onUndo = null) {
  const box = $(targetId);
  if (!box) return;
  box.hidden = false;
  const textEl = box.querySelector(".notice-text");
  const undoBtn = box.querySelector(".notice-undo");
  textEl.textContent = message;
  if (onUndo) {
    undoBtn.hidden = false;
    undoBtn.onclick = () => {
      onUndo();
      box.hidden = true;
    };
  } else {
    undoBtn.hidden = true;
    undoBtn.onclick = null;
  }
}

function hideNotice(targetId) {
  const box = $(targetId);
  if (box) box.hidden = true;
}

function applyLocale() {
  const dict = COPY[state.lang];
  $("#privacy-note").textContent = dict.privacyNote;
  $("#tab-sanitize").textContent = dict.tabs.sanitize;
  $("#tab-audit").textContent = dict.tabs.audit;
  $("#tab-build").textContent = dict.tabs.build;

  $$(".lang-btn").forEach((btn) => {
    btn.setAttribute("aria-pressed", btn.dataset.lang === state.lang ? "true" : "false");
  });

  const h = dict.headers[state.tab];
  $("#workspace-title").textContent = h.title;
  $("#workspace-desc").textContent = h.desc;
  document.documentElement.lang = state.lang;
}

function switchTab(nextTab) {
  state.tab = nextTab;
  $$(".nav-tab").forEach((btn) => {
    btn.setAttribute("aria-selected", btn.dataset.tab === nextTab ? "true" : "false");
  });
  $$(".tab-panel").forEach((panel) => {
    panel.hidden = panel.id !== `panel-${nextTab}`;
  });
  applyLocale();
  writeUrlState();
}

function renderSanitize() {
  const input = $("#sanitize-input").value;
  $("#sanitize-meta").textContent = `${input.length} chars`;
  const outputWrap = $("#sanitize-result-wrap");
  const emptyBox = $("#sanitize-empty");

  if (!input.trim()) {
    outputWrap.hidden = true;
    emptyBox.hidden = false;
    $("#sanitize-empty-text").textContent = COPY[state.lang].emptySanitize;
    $("#btn-copy-sanitized").disabled = true;
    $("#btn-copy-curl").disabled = true;
    return;
  }

  emptyBox.hidden = true;
  outputWrap.hidden = false;

  const opts = {
    redactTokens: $("#opt-tokens").checked,
    redactCookies: $("#opt-cookies").checked,
    redactApiKeys: $("#opt-apikeys").checked,
    redactEmails: $("#opt-emails").checked,
    anonymizeHost: $("#opt-host").checked,
    redactPrivateIps: $("#opt-ips").checked,
  };

  const { output, counts, total } = sanitizeText(input, opts);
  const curlCmd = httpToCurl(output);

  $("#sanitize-output").textContent = output;
  $("#sanitize-count-total").textContent = String(total);
  $("#sanitize-count-tokens").textContent = String(counts.jwt + counts.bearer);
  $("#sanitize-count-cookies").textContent = String(counts.cookie);
  $("#sanitize-count-keys").textContent = String(counts.apiKey + counts.email + counts.privateIp + counts.host);

  $("#btn-copy-sanitized").disabled = false;

  const curlWrap = $("#curl-preview-wrap");
  if (curlCmd) {
    curlWrap.hidden = false;
    $("#curl-output").textContent = curlCmd;
    $("#btn-copy-curl").disabled = false;
  } else {
    curlWrap.hidden = true;
    $("#btn-copy-curl").disabled = true;
  }
}

function renderAudit() {
  const input = $("#audit-input").value;
  const platform = $("#audit-platform").value;
  state.platform = platform;
  writeUrlState();

  $("#audit-meta").textContent = `${input.split(/\s+/).filter(Boolean).length} words`;

  const emptyBox = $("#audit-empty");
  const resultWrap = $("#audit-result-wrap");

  if (!input.trim()) {
    emptyBox.hidden = false;
    resultWrap.hidden = true;
    $("#audit-empty-text").textContent = COPY[state.lang].emptyAudit;
    $("#btn-auto-redact").disabled = true;
    return;
  }

  emptyBox.hidden = true;
  resultWrap.hidden = false;

  const { verdict, alerts, stats } = auditDraft(input, platform);
  const vBar = $("#verdict-bar");
  vBar.className = "verdict-bar";

  let summary = "";
  if (verdict === "REJECT_SLOP") {
    vBar.classList.add("verdict-bar--reject");
    summary = state.lang === "id"
      ? "Jangan dikirim. Selesaikan blocker atau gugurkan temuan agar Signal akun aman."
      : "Do not submit. Resolve blocker signals or drop the finding to protect researcher Signal.";
  } else if (verdict === "NEEDS_VERIFICATION") {
    vBar.classList.add("verdict-bar--hold");
    summary = state.lang === "id"
      ? "Tahan dulu. Lengkapi bukti kontrol atau sensor kredensial aktif lalu uji ulang."
      : "Hold submission. Add missing control proof or redact active credentials and re-check.";
  } else {
    vBar.classList.add("verdict-bar--pass");
    summary = state.lang === "id"
      ? "Lolos saringan statis anti-slop. Lakukan review akhir scope dan duplikat secara manual."
      : "Passed static anti-slop screen. Complete final human review of scope and duplicates.";
  }

  $("#verdict-code").textContent = verdict;
  $("#verdict-summary").textContent = summary;

  $("#audit-stat-blockers").textContent = String(stats.blockers);
  $("#audit-stat-highs").textContent = String(stats.highs);
  $("#audit-stat-mediums").textContent = String(stats.mediums);
  $("#audit-stat-redactions").textContent = String(stats.redactions);

  $("#btn-auto-redact").disabled = stats.redactions === 0;

  const tbody = $("#audit-tbody");
  tbody.innerHTML = "";
  const tableWrap = $("#audit-table-wrap");
  const passBox = $("#audit-pass-note");

  if (alerts.length === 0) {
    tableWrap.hidden = true;
    passBox.hidden = false;
  } else {
    tableWrap.hidden = false;
    passBox.hidden = true;
    for (const a of alerts) {
      const tr = document.createElement("tr");
      const sevClass = `sev-tag sev-tag--${a.severity.toLowerCase()}`;

      const tdSev = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = sevClass;
      badge.textContent = a.severity;
      tdSev.appendChild(badge);

      const tdCode = document.createElement("td");
      tdCode.className = "mono-code";
      tdCode.textContent = a.code;

      const tdMsg = document.createElement("td");
      tdMsg.textContent = a.message;

      const tdEv = document.createElement("td");
      tdEv.className = "mono-code";
      tdEv.textContent = a.evidence;

      tr.append(tdSev, tdCode, tdMsg, tdEv);
      tbody.appendChild(tr);
    }
  }
}

function renderBuilder() {
  const md = buildReportMarkdown({
    platform: $("#b-platform").value,
    bugClass: $("#b-class").value.trim(),
    endpoint: $("#b-endpoint").value.trim(),
    host: $("#b-host").value.trim(),
    attackerRole: $("#b-role").value.trim(),
    concreteImpact: $("#b-impact").value.trim(),
    boundary: $("#b-boundary").value.trim(),
    controlExpected: $("#b-control").value.trim(),
    actualObserved: $("#b-actual").value.trim(),
    rawHttp: $("#b-http").value,
  });
  $("#build-output").textContent = md;
  $("#build-meta").textContent = `${md.length} chars`;
}

async function copyText(text, noticeTarget) {
  try {
    await navigator.clipboard.writeText(text);
    showNotice(noticeTarget, COPY[state.lang].copied);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    showNotice(noticeTarget, COPY[state.lang].copied);
  }
}

function downloadMarkdown(filename, content) {
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function init() {
  readUrlState();

  $("#audit-platform").value = state.platform;
  if (["hackerone", "google", "msrc", "apple", "vdp-id"].includes(state.platform)) {
    $("#b-platform").value = state.platform;
  }

  // Navigation tabs
  $$(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Language toggle
  $$(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.lang = btn.dataset.lang;
      applyLocale();
      writeUrlState();
      renderSanitize();
      renderAudit();
    });
  });

  // Tab 1: Sanitize HTTP
  $("#sanitize-input").addEventListener("input", () => {
    hideNotice("#sanitize-notice");
    renderSanitize();
  });
  $$("#panel-sanitize input[type='checkbox']").forEach((cb) => {
    cb.addEventListener("change", renderSanitize);
  });
  $("#btn-load-http").addEventListener("click", () => {
    hideNotice("#sanitize-notice");
    $("#sanitize-input").value = SAMPLE_RAW_HTTP;
    renderSanitize();
  });
  $("#btn-clear-http").addEventListener("click", () => {
    const prev = $("#sanitize-input").value;
    if (!prev) return;
    state.undoBuffer.sanitize = prev;
    $("#sanitize-input").value = "";
    renderSanitize();
    showNotice("#sanitize-notice", COPY[state.lang].cleared, () => {
      $("#sanitize-input").value = state.undoBuffer.sanitize || "";
      renderSanitize();
    });
  });
  $("#btn-copy-sanitized").addEventListener("click", () => {
    copyText($("#sanitize-output").textContent, "#sanitize-notice");
  });
  $("#btn-copy-curl").addEventListener("click", () => {
    copyText($("#curl-output").textContent, "#sanitize-notice");
  });

  // Tab 2: Audit Draft
  $("#audit-input").addEventListener("input", () => {
    hideNotice("#audit-notice");
    renderAudit();
  });
  $("#audit-platform").addEventListener("change", renderAudit);
  $("#btn-load-slop").addEventListener("click", () => {
    hideNotice("#audit-notice");
    $("#audit-input").value = SAMPLE_SLOP_DRAFT;
    renderAudit();
  });
  $("#btn-load-clean").addEventListener("click", () => {
    hideNotice("#audit-notice");
    $("#audit-input").value = SAMPLE_CLEAN_DRAFT;
    renderAudit();
  });
  $("#btn-clear-audit").addEventListener("click", () => {
    const prev = $("#audit-input").value;
    if (!prev) return;
    state.undoBuffer.audit = prev;
    $("#audit-input").value = "";
    renderAudit();
    showNotice("#audit-notice", COPY[state.lang].cleared, () => {
      $("#audit-input").value = state.undoBuffer.audit || "";
      renderAudit();
    });
  });
  $("#btn-auto-redact").addEventListener("click", () => {
    const prev = $("#audit-input").value;
    state.undoBuffer.audit = prev;
    const { output } = sanitizeText(prev, {
      redactTokens: true,
      redactCookies: true,
      redactApiKeys: true,
      redactEmails: false,
    });
    $("#audit-input").value = output;
    renderAudit();
    showNotice("#audit-notice", COPY[state.lang].autoRedacted, () => {
      $("#audit-input").value = state.undoBuffer.audit || "";
      renderAudit();
    });
  });

  // Tab 3: Build Report
  $$("#panel-build input, #panel-build select, #panel-build textarea").forEach((el) => {
    el.addEventListener("input", renderBuilder);
    el.addEventListener("change", renderBuilder);
  });
  $("#btn-copy-report").addEventListener("click", () => {
    copyText($("#build-output").textContent, "#build-notice");
  });
  $("#btn-download-report").addEventListener("click", () => {
    const plat = $("#b-platform").value;
    downloadMarkdown(`report-${plat}.md`, $("#build-output").textContent);
  });
  $("#btn-send-to-audit").addEventListener("click", () => {
    const md = $("#build-output").textContent;
    const plat = $("#b-platform").value;
    $("#audit-input").value = md;
    $("#audit-platform").value = plat;
    switchTab("audit");
    renderAudit();
    showNotice("#audit-notice", COPY[state.lang].sentToAudit);
  });

  // Initial state: load sample HTTP so first-time visitor immediately sees the instrument working
  $("#sanitize-input").value = SAMPLE_RAW_HTTP;
  $("#audit-input").value = SAMPLE_SLOP_DRAFT;

  switchTab(state.tab);
  renderSanitize();
  renderAudit();
  renderBuilder();
}

init();
