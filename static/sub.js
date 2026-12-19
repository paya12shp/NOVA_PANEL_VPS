/* Nova Panel - public subscription page */
(function () {
  "use strict";
  var N = window.NOVA, $ = N.$, t = N.t, esc = N.esc;
  var TOKEN = document.documentElement.getAttribute("data-token");
  var BASE = "/sub/" + TOKEN;
  var PNAME = { vless: "VLESS", vmess: "VMess", trojan: "Trojan", wireguard: "WireGuard", openvpn: "OpenVPN" };
  var PCOL = { vless: "p-vless", vmess: "p-vmess", trojan: "p-trojan", wireguard: "p-wireguard", openvpn: "p-openvpn" };
  var rng = "24h", info = null, lastRtt = null;

  function msClass(ms) { return ms == null ? "wait" : ms < 150 ? "" : ms < 350 ? "mid" : "hi"; }
  function msHtml(ms) { return '<span class="ms ' + msClass(ms) + '">' + (ms == null ? "..." : Math.round(ms) + " ms") + "</span>"; }

  /* measure round-trip time to the server (HTTP, warm connection, median of n) */
  function measure(n) {
    n = n || 5;
    var samples = [];
    function one() {
      var t0 = performance.now();
      return fetch(N.prefix + BASE + "/ping?_=" + Date.now() + Math.random(), { cache: "no-store" }).then(function (r) { return r.json(); }).then(function () { return performance.now() - t0; });
    }
    return one().catch(function () { return null; }).then(function () { /* warm-up */
      var p = Promise.resolve();
      for (var i = 0; i < n; i++) p = p.then(function () { return one().then(function (ms) { samples.push(ms); }, function () {}); });
      return p;
    }).then(function () {
      if (!samples.length) return null;
      samples.sort(function (a, b) { return a - b; });
      return samples[Math.floor(samples.length / 2)];
    });
  }

  function render(d) {
    info = d;
    var p = d.total ? N.pct(d.used, d.total) : 0;
    var left = d.total ? Math.max(0, d.total - d.used) : null;
    var ok = d.status === "active";
    var badge = '<span class="badge ' + d.status + '">' + esc(t(d.status)) + "</span>";
    $("#app").innerHTML =
      '<div class="subwrap"><div class="subhead glass"><div class="logo">' + N.logoSvg + '</div><div class="grow"><b style="font-size:18px">' + esc(d.name) + '</b><div class="dim" style="font-size:12px">' + esc(t("sub_title")) + " · NOVA</div></div>" + badge +
      '<button class="btn sm" id="lang">' + esc(t("lang")) + "</button></div>" +
      (ok ? "" : '<div class="note">' + esc(t("acct_inactive")) + "</div>") +
      '<div class="card subhero"><div style="text-align:center">' + N.ring(d.total ? p : (d.used ? 8 : 0), 190, d.total ? N.num(p) + "%" : "\u221e", d.total ? esc(t("used")) : esc(t("unlimited"))) + "</div><div>" +
      '<div class="stats4">' +
      stat(t("used"), N.bytes(d.used)) + stat(t("remaining_vol"), left == null ? "\u221e" : N.bytes(left)) +
      stat(t("total_vol"), d.total ? N.bytes(d.total) : "\u221e") + stat(t("expires_in"), d.expire ? N.num(d.days_left) + " " + t("day") : t("never")) +
      stat(t("download"), N.bytes(d.down)) + stat(t("upload"), N.bytes(d.up)) + "</div></div></div>" +
      '<div class="card"><div class="pingbox"><div><div class="dim" style="font-size:12px;margin-bottom:6px">' + esc(t("ping_ms")) + '</div><div class="pingbig" id="bigPing">--<small>ms</small></div></div>' +
      '<div class="grow"></div><div class="row"><span class="dot" id="srvDot"></span><span id="srvTxt" class="muted">' + esc(t("measuring")) + '</span><button class="btn sm primary" id="retest">' + N.icon("refresh") + esc(t("test_all")) + "</button></div></div></div>" +
      '<div class="card"><h3>' + N.icon("pulse") + esc(t("usage_chart")) + '<span class="sub"><span class="seg" id="rngSeg">' + [["24h", "last24"], ["7d", "last7"], ["30d", "last30"]].map(function (r) { return '<button data-r="' + r[0] + '" class="' + (r[0] === rng ? "on" : "") + '">' + esc(t(r[1])) + "</button>"; }).join("") + '</span></h3>' +
      '<div class="legend" style="margin-bottom:8px"><span><i style="background:#22d3ee"></i>' + esc(t("download")) + '</span><span><i style="background:#7c5cff"></i>' + esc(t("upload")) + '</span></div><div class="chart" id="chart"></div></div>' +
      '<div class="card"><h3>' + N.icon("link") + esc(t("sub_link")) + '</h3><div class="row" style="align-items:flex-start;gap:20px"><div class="qrbox" id="subQr"></div><div class="grow" style="min-width:240px;display:flex;flex-direction:column;gap:12px">' +
      '<div class="copybox"><code>' + esc(d.sub_url) + '</code><button class="btn sm primary" id="copySub">' + N.icon("copy") + esc(t("copy")) + '</button></div><div class="dim">' + esc(t("sub_import")) + '</div>' +
      '<div class="dim" style="font-size:12px">' + esc(t("protocols_hint")) + ': v2rayNG · Hiddify · Streisand · NekoBox · Shadowrocket · WireGuard · OpenVPN Connect</div></div></div></div>' +
      '<div class="card"><h3>' + N.icon("plug") + esc(t("config_list")) + '<span class="sub">' + N.num(d.configs.length) + '</span></h3><div id="cfgList" style="display:flex;flex-direction:column;gap:10px"></div></div>' +
      '<div class="footer">Nova Panel</div></div>';
    $("#lang").onclick = function () { N.toggleLang(function () { render(info); drawChart(); runPing(); }); };
    $("#retest").onclick = runPing;
    $("#copySub").onclick = function () { N.copy(d.sub_url); };
    N.$$("#rngSeg button").forEach(function (b) { b.onclick = function () { rng = b.getAttribute("data-r"); N.$$("#rngSeg button").forEach(function (x) { x.classList.toggle("on", x === b); }); drawChart(); }; });
    fetch(N.prefix + BASE + "/qr/sub").then(function (r) { return r.ok ? r.text() : ""; }).then(function (s) { var q = $("#subQr"); if (q) q.innerHTML = s; });
    var cl = $("#cfgList");
    if (!d.configs.length) cl.innerHTML = '<div class="dim empty">-</div>';
    d.configs.forEach(function (c) {
      var row = N.el('<div class="cfg" data-i="' + c.idx + '"><span class="dot ' + (c.up ? "on" : "bad") + '" title="' + esc(c.up ? t("port_open") : t("port_closed")) + '"></span><div class="info"><b>' + esc(c.name) + '</b><small class="ltr">' + esc(PNAME[c.protocol] || c.protocol) + " · " + c.network.toUpperCase() + (c.security === "tls" ? " · TLS" : "") + " · " + c.port + '</small></div>' +
        '<span class="chip ' + (PCOL[c.protocol] || "") + '">' + esc(PNAME[c.protocol] || c.protocol) + '</span><span class="msbox">' + msHtml(lastRtt) + '</span><div class="btns"></div></div>');
      var bt = $(".btns", row);
      if (c.link) { var b1 = mk("copy", t("copy")); b1.onclick = function () { N.copy(c.link); }; bt.appendChild(b1); }
      if (c.has_qr) { var b2 = mk("qr", t("qr")); b2.onclick = function () { showQr(c); }; bt.appendChild(b2); }
      if (c.file) { var a = document.createElement("a"); a.className = "btn icon sm"; a.title = t("download_file"); a.innerHTML = N.icon("download"); a.href = N.prefix + BASE + "/file/" + c.inbound_id; a.setAttribute("download", ""); bt.appendChild(a); }
      cl.appendChild(row);
    });
  }
  function stat(l, v) { return '<div class="stat"><small>' + esc(l) + "</small><b>" + esc(v) + "</b></div>"; }
  function mk(ic, title) { var b = document.createElement("button"); b.type = "button"; b.className = "btn icon sm"; b.title = title; b.innerHTML = N.icon(ic); return b; }
  function showQr(c) {
    fetch(N.prefix + BASE + "/qr/" + c.idx).then(function (r) { return r.ok ? r.text() : Promise.reject(new Error(t("no_qr"))); }).then(function (svg) {
      var body = N.el('<div style="display:flex;flex-direction:column;align-items:center;gap:14px"><div class="qrbox" style="width:240px;height:240px"></div></div>');
      $(".qrbox", body).innerHTML = svg;
      N.modal({ title: c.name, cls: "slim", body: body, noFocus: true });
    }).catch(function (e) { N.toast(e.message, "err"); });
  }
  function drawChart() {
    N.get(BASE + "/traffic?range=" + rng, { noRedirect: true }).then(function (d) { var h = $("#chart"); if (h) N.areaChart(h, d, { height: 230 }); }, function () {});
  }
  var running = false;
  function runPing() {
    if (running) return; running = true;
    var big = $("#bigPing"), dot = $("#srvDot"), txt = $("#srvTxt");
    if (txt) txt.textContent = t("measuring");
    N.$$(".msbox").forEach(function (b) { b.innerHTML = msHtml(null); });
    measure(5).then(function (ms) {
      running = false; lastRtt = ms;
      if (!$("#bigPing")) return;
      big.innerHTML = (ms == null ? "--" : Math.round(ms)) + "<small>ms</small>";
      big.style.color = ms == null ? "" : ms < 150 ? "var(--ok)" : ms < 350 ? "var(--warn)" : "var(--bad)";
      dot.className = "dot " + (ms == null ? "bad" : "on"); txt.textContent = ms == null ? t("conn_down") : t("conn_up");
      N.$$(".msbox").forEach(function (b) { b.innerHTML = msHtml(ms); });
    });
  }
  function load() {
    N.get(BASE + "/info", { noRedirect: true }).then(function (d) { render(d); drawChart(); runPing(); }, function (e) {
      $("#app").innerHTML = '<div class="center"><div class="card login"><div class="logo">' + N.logoSvg + '</div><h1>404</h1><p>' + esc(e.message) + "</p></div></div>";
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    load();
    setInterval(function () { if (!document.hidden && info) N.get(BASE + "/info", { noRedirect: true }).then(function (d) { var keep = lastRtt; render(d); lastRtt = keep; drawChart(); N.$$(".msbox").forEach(function (b) { b.innerHTML = msHtml(lastRtt); }); var big = $("#bigPing"); if (big && lastRtt != null) big.innerHTML = Math.round(lastRtt) + "<small>ms</small>"; }, function () {}); }, 30000);
    setInterval(function () { if (!document.hidden && info) runPing(); }, 45000);
  });
})();
