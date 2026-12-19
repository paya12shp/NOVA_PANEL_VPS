/* Nova Panel - admin application */
(function () {
  "use strict";
  var N = window.NOVA, $ = N.$, t = N.t, esc = N.esc;
  var state = { route: "dashboard", timers: [], inbounds: [], me: "" };
  var NAV = [["dashboard", "grid", "dashboard"], ["users", "users", "users"], ["inbounds", "plug", "inbounds"], ["cores", "cpu", "cores"], ["settings", "gear", "settings"]];
  var PCOL = { vless: "p-vless", vmess: "p-vmess", trojan: "p-trojan", wireguard: "p-wireguard", openvpn: "p-openvpn" };
  var PNAME = { vless: "VLESS", vmess: "VMess", trojan: "Trojan", wireguard: "WireGuard", openvpn: "OpenVPN" };

  function clearTimers() { state.timers.forEach(function (x) { clearInterval(x); clearTimeout(x); }); state.timers = []; }
  function every(fn, ms) { state.timers.push(setInterval(fn, ms)); }
  function fail(e) { N.toast(e && e.message ? e.message : t("error"), "err"); }
  function pchip(p) { return '<span class="chip ' + (PCOL[p] || "") + '">' + esc(PNAME[p] || p) + "</span>"; }
  function netchips(ib) {
    var h = "";
    h += '<span class="chip ' + (ib.transport === "udp" ? "tag-udp" : "tag-tcp") + '">' + (ib.transport === "udp" ? "UDP" : "TCP") + "</span>";
    if (ib.security === "tls") h += '<span class="chip tag-tls">TLS</span>';
    if (ib.protocol !== "wireguard" && ib.protocol !== "openvpn" && ib.network !== "tcp" && ib.network !== "kcp") h += '<span class="chip">' + esc(ib.network.toUpperCase()) + "</span>";
    if (ib.network === "kcp") h += '<span class="chip">mKCP</span>';
    return h;
  }
  function loadingHtml() { return '<div class="grid g4"><div class="card"><div class="skeleton" style="height:90px"></div></div><div class="card"><div class="skeleton" style="height:90px"></div></div><div class="card"><div class="skeleton" style="height:90px"></div></div><div class="card"><div class="skeleton" style="height:90px"></div></div></div>'; }

  /* ================= shell ================= */
  function shell() {
    var nav = NAV.map(function (n) { return '<a data-r="' + n[0] + '">' + N.icon(n[1]) + '<span data-i="' + n[2] + '"></span></a>'; }).join("");
    var mob = NAV.map(function (n) { return '<a data-r="' + n[0] + '">' + N.icon(n[1]) + '<span data-i="' + n[2] + '"></span></a>'; }).join("");
    $("#root").innerHTML =
      '<div class="app"><aside class="side glass"><div class="brand"><div class="logo">' + N.logoSvg + '</div><div><b>NOVA</b><small data-i="app"></small></div></div>' +
      '<nav class="nav">' + nav + '</nav><div class="foot"><button class="btn sm" id="langBtn"></button>' +
      '<div class="me"><div class="avatar" id="meAv">A</div><div class="who"><b id="meName"></b><small>admin</small></div>' +
      '<button class="btn icon sm danger" id="logoutBtn" data-ti="logout">' + N.icon("logout") + "</button></div></div></aside>" +
      '<main class="main"><header class="top glass"><div class="grow"><h1 id="pageTitle"></h1></div><button class="btn sm" id="langBtn2"></button>' +
      '<button class="btn icon sm danger" id="logoutBtn2" data-ti="logout">' + N.icon("logout") + '</button></header><div id="view"></div></main></div>' +
      '<nav class="mobnav">' + mob + "</nav>";
    N.$$("[data-r]").forEach(function (a) { a.onclick = function () { location.hash = "#/" + a.getAttribute("data-r"); }; });
    function lang() { N.toggleLang(function () { setLangBtn(); route(true); }); }
    $("#langBtn").onclick = lang; $("#langBtn2").onclick = lang;
    function out() { N.post("/api/logout").then(function () { location.reload(); }, fail); }
    $("#logoutBtn").onclick = out; $("#logoutBtn2").onclick = out;
    setLangBtn(); N.applyLang();
  }
  function setLangBtn() { $("#langBtn").innerHTML = N.icon("globe") + esc(t("lang")); $("#langBtn2").textContent = t("lang"); }

  function route(force) {
    var r = (location.hash || "#/dashboard").replace(/^#\/?/, "").split("/")[0] || "dashboard";
    if (!NAV.some(function (n) { return n[0] === r; })) r = "dashboard";
    clearTimers(); state.route = r;
    N.$$("[data-r]").forEach(function (a) { a.classList.toggle("on", a.getAttribute("data-r") === r); });
    $("#pageTitle").textContent = t(r);
    var v = $("#view"); v.innerHTML = loadingHtml();
    ({ dashboard: pDashboard, users: pUsers, inbounds: pInbounds, cores: pCores, settings: pSettings })[r](v);
  }

  /* ================= dashboard ================= */
  function pDashboard(v) {
    var rng = N.store.get("nova_rng", "24h");
    Promise.all([N.get("/api/overview"), N.get("/api/traffic?range=" + rng), N.get("/api/system")]).then(function (res) {
      if (state.route !== "dashboard") return;
      var o = res[0], tr = res[1], sy = res[2];
      var c = o.clients, tt = o.traffic;
      var spark = tr.down.map(function (d, i) { return d + tr.up[i]; });
      var usedTop = o.top.length ? o.top.map(function (u) {
        var p = u.total ? N.pct(u.used, u.total) : 0;
        return '<div class="it"><div class="avatar">' + esc((u.name || "?")[0].toUpperCase()) + '</div><div class="grow"><div class="n"><span>' + esc(u.name) + '</span><span class="ltr">' + N.bytes(u.used) + (u.total ? " / " + N.bytes(u.total) : "") + '</span></div><div class="bar ' + (p > 90 ? "bad" : p > 70 ? "warn" : "") + '"><i style="width:' + (u.total ? p : Math.min(100, 8)) + '%"></i></div></div></div>';
      }).join("") : '<div class="empty dim">' + esc(t("no_users")) + "</div>";
      var prot = o.protocols.map(function (p) { return '<div class="kvline"><span>' + pchip(p.p) + '</span><b>' + N.num(p.n) + " " + esc(t("users_n")) + "</b></div>"; }).join("") || '<div class="dim">-</div>';
      var cores = ["xray", "wireguard", "openvpn"].map(function (k) {
        var s = o.cores[k];
        return '<div class="kvline"><span>' + esc(t("core_" + k)) + '</span><span class="row" style="gap:8px"><span class="dim ltr">' + esc(s.version || "") + '</span><span class="dot ' + (s.running ? "on" : s.installed ? "warn" : "bad") + '"></span><b>' + esc(s.running ? t("running") : s.installed ? t("stopped") : t("not_installed")) + "</b></span></div>";
      }).join("");
      v.innerHTML = '<div class="page">' +
        '<div class="grid g4">' +
        kpi("users", "c1", N.num(c.total), t("total_users"), "") +
        kpi("pulse", "c4", N.num(c.online) + "<small>/ " + N.num(c.active) + "</small>", t("online_now"), "") +
        kpi("bolt", "c2", '<span class="ltr">' + N.bytes(tt.up + tt.down) + "</span>", t("total_traffic"), N.sparkline(spark, "#22d3ee")) +
        kpi("globe", "c3", '<span class="ltr">' + N.bytes(tt.day_up + tt.day_down) + "</span>", t("today_traffic"), N.sparkline(tr.up, "#f472b6")) +
        '</div><div class="grid g-main"><div class="card"><h3>' + N.icon("pulse") + esc(t("traffic")) +
        '<span class="sub"><span class="seg" id="rngSeg">' + [["24h", "last24"], ["7d", "last7"], ["30d", "last30"]].map(function (r) { return '<button data-r="' + r[0] + '" class="' + (r[0] === rng ? "on" : "") + '">' + esc(t(r[1])) + "</button>"; }).join("") + '</span></h3>' +
        '<div class="legend" style="margin-bottom:8px"><span><i style="background:#22d3ee"></i>' + esc(t("download")) + '</span><span><i style="background:#7c5cff"></i>' + esc(t("upload")) + '</span></div><div class="chart" id="trChart"></div></div>' +
        '<div class="card"><h3>' + N.icon("cpu") + esc(t("system")) + '<span class="sub ltr">v' + esc(o.version) + '</span></h3><div id="sysbox"></div></div></div>' +
        '<div class="grid g3"><div class="card"><h3>' + N.icon("users") + esc(t("top_users")) + '</h3><div class="toplist">' + usedTop + "</div></div>" +
        '<div class="card"><h3>' + N.icon("plug") + esc(t("protocols")) + "</h3>" + prot + "</div>" +
        '<div class="card"><h3>' + N.icon("cpu") + esc(t("cores_state")) + "</h3>" + cores + "</div></div></div>";
      N.areaChart($("#trChart"), tr, { height: 250 });
      sysRender(sy);
      N.$$("#rngSeg button").forEach(function (b) { b.onclick = function () { N.store.set("nova_rng", b.getAttribute("data-r")); pDashboard(v); }; });
      var rz = N.debounce(function () { var h = $("#trChart"); if (h) N.areaChart(h, tr, { height: 250 }); }, 200);
      window.onresize = rz;
      every(function () { N.get("/api/system").then(sysRender, function () {}); }, 3000);
      every(function () { pDashboardSoft(); }, 30000);
    }, fail);
  }
  function pDashboardSoft() { if (state.route === "dashboard" && !document.hidden) pDashboard($("#view")); }
  function kpi(ic, col, val, lab, spark) {
    return '<div class="card kpi hover"><div class="ico ' + col + '">' + N.icon(ic) + '</div><div class="val">' + val + '</div><div class="lab">' + esc(lab) + "</div>" + (spark || "") + "</div>";
  }
  function sysRender(s) {
    var b = $("#sysbox"); if (!b) return;
    var mp = N.pct(s.mem.used, s.mem.total), dp = N.pct(s.disk.used, s.disk.total);
    b.innerHTML = '<div class="sysrow">' + ringBox(s.cpu, t("cpu")) + ringBox(mp, t("ram")) + ringBox(dp, t("disk")) + "</div>" +
      '<div class="sysmeta"><div>' + N.icon("down").replace("<svg", '<svg width="14" height="14" style="stroke:#22d3ee;fill:none;stroke-width:2;vertical-align:-2px"') + " " + esc(t("download")) + "<b class='ltr'>" + N.speed(s.rx_speed) + "</b></div>" +
      "<div>" + N.icon("up").replace("<svg", '<svg width="14" height="14" style="stroke:#7c5cff;fill:none;stroke-width:2;vertical-align:-2px"') + " " + esc(t("upload")) + "<b class='ltr'>" + N.speed(s.tx_speed) + "</b></div>" +
      "<div>" + esc(t("uptime")) + "<b class='ltr'>" + N.dur(s.uptime) + "</b></div>" +
      "<div>" + esc(t("load")) + "<b class='ltr'>" + s.load.join(" / ") + "</b></div>" +
      "<div>" + esc(t("ram")) + "<b class='ltr'>" + N.bytes(s.mem.used) + " / " + N.bytes(s.mem.total) + "</b></div>" +
      "<div>" + esc(t("disk")) + "<b class='ltr'>" + N.bytes(s.disk.used) + " / " + N.bytes(s.disk.total) + "</b></div></div>";
  }
  function ringBox(p, lab) { return "<div>" + N.ring(p, 92, Math.round(p) + "%", "") + '<div class="dim" style="margin-top:6px;font-size:12px">' + esc(lab) + "</div></div>"; }

  /* ================= users ================= */
  var uq = "";
  function pUsers(v) {
    Promise.all([N.get("/api/clients"), N.get("/api/inbounds")]).then(function (res) {
      if (state.route !== "users") return;
      state.inbounds = res[1].inbounds;
      var list = res[0].clients;
      v.innerHTML = '<div class="page"><div class="card"><div class="row between" style="margin-bottom:14px"><div class="row grow">' +
        '<input class="input" id="uSearch" style="max-width:300px" data-ph="search" value="' + esc(uq) + '"><span class="chip">' + N.num(list.length) + " " + esc(t("users_n")) + '</span></div>' +
        '<button class="btn primary" id="addU">' + N.icon("plus") + esc(t("add_user")) + '</button></div><div id="uTable"></div></div></div>';
      N.applyLang(v);
      $("#addU").onclick = function () { userForm(null, function () { pUsers(v); }); };
      var draw = function () {
        uq = $("#uSearch").value.trim().toLowerCase();
        var rows = list.filter(function (u) { return !uq || u.name.toLowerCase().indexOf(uq) >= 0; });
        $("#uTable").innerHTML = rows.length ? usersTable(rows) : '<div class="empty">' + N.icon("users") + "<div>" + esc(t("no_users")) + "</div><small>" + esc(t("no_users_sub")) + "</small></div>";
        bindUsers(rows, v);
      };
      $("#uSearch").oninput = N.debounce(draw, 120);
      draw();
      every(function () { if (!document.querySelector(".overlay") && state.route === "users" && document.activeElement !== $("#uSearch")) pUsers(v); }, 20000);
    }, fail);
  }
  function statusBadge(u) {
    if (u.status === "active" && u.online) return '<span class="badge online">' + esc(t("online")) + "</span>";
    return '<span class="badge ' + u.status + '">' + esc(t(u.status)) + "</span>";
  }
  function expireText(u) {
    if (!u.expire) return esc(t("never"));
    if (u.days_left <= 0) return '<span style="color:var(--warn)">' + esc(N.date(u.expire)) + "</span>";
    return N.num(u.days_left) + " " + esc(t("days_left"));
  }
  function usersTable(rows) {
    return '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>' + esc(t("name")) + "</th><th>" + esc(t("status")) + "</th><th>" + esc(t("usage")) + "</th><th>" + esc(t("expire")) + "</th><th>" + esc(t("protocols")) + '</th><th></th></tr></thead><tbody>' +
      rows.map(function (u) {
        var p = u.total ? N.pct(u.used, u.total) : 0;
        return '<tr data-id="' + u.id + '"><td data-l="' + esc(t("name")) + '"><div class="uname"><div class="avatar">' + esc((u.name[0] || "?").toUpperCase()) + '</div><div><b>' + esc(u.name) + "</b><small>" + (u.last_seen ? esc(N.datetime(u.last_seen)) : esc(t("never_seen"))) + "</small></div></div></td>" +
          '<td data-l="' + esc(t("status")) + '">' + statusBadge(u) + "</td>" +
          '<td data-l="' + esc(t("usage")) + '"><div class="usage"><div class="t"><span class="ltr">' + N.bytes(u.used) + "</span><span class=\"ltr\">" + (u.total ? N.bytes(u.total) : "\u221e") + '</span></div><div class="bar ' + (p > 90 ? "bad" : p > 70 ? "warn" : "") + '"><i style="width:' + (u.total ? p : (u.used ? 12 : 0)) + '%"></i></div></div></td>' +
          '<td data-l="' + esc(t("expire")) + '">' + expireText(u) + "</td>" +
          '<td data-l="' + esc(t("protocols")) + '"><div class="chips">' + u.protocols.map(pchip).join("") + "</div></td>" +
          '<td><div class="acts"><button class="btn sm primary" data-a="view">' + N.icon("eye") + esc(t("config")) + "</button>" +
          (u.sub_url ? '<button class="btn icon sm" data-a="sub" data-ti="sub_link">' + N.icon("link") + "</button>" : "") +
          '<button class="btn icon sm" data-a="edit" data-ti="edit">' + N.icon("edit") + "</button>" +
          '<button class="btn icon sm ' + (u.status === "disabled" ? "good" : "") + '" data-a="toggle" data-ti="' + (u.status === "disabled" ? "enable" : "disable") + '">' + N.icon("power") + "</button>" +
          '<button class="btn icon sm danger" data-a="del" data-ti="delete">' + N.icon("trash") + "</button></div></td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function bindUsers(rows, v) {
    N.applyLang($("#uTable"));
    var map = {}; rows.forEach(function (u) { map[u.id] = u; });
    N.$$("#uTable tr[data-id]").forEach(function (tr) {
      var u = map[tr.getAttribute("data-id")];
      N.$$("[data-a]", tr).forEach(function (b) {
        b.onclick = function () {
          var a = b.getAttribute("data-a"), reload = function () { pUsers(v); };
          if (a === "view") userView(u.id, reload);
          else if (a === "sub") N.copy(u.sub_url);
          else if (a === "edit") userForm(u, reload);
          else if (a === "toggle") N.post("/api/clients/" + u.id + "/toggle").then(function (r) { N.warn(r.warnings); reload(); }, fail);
          else if (a === "del") N.confirm(t("confirm_delete"), t("delete"), true).then(function (ok) { if (ok) N.del("/api/clients/" + u.id).then(function (r) { N.toast(t("deleted")); N.warn(r.warnings); reload(); }, fail); });
        };
      });
    });
  }
  function pickList(selected) {
    if (!state.inbounds.length) return '<div class="note">' + esc(t("no_inbounds_msg")) + "</div>";
    return '<div class="pick-list">' + state.inbounds.map(function (ib) {
      return '<label class="pick-item"><input type="checkbox" value="' + ib.id + '"' + (selected.indexOf(ib.id) >= 0 ? " checked" : "") + '><span class="ck">' + N.icon("check") + '</span><span class="meta"><b>' + esc(ib.name) + '</b><small class="ltr">' + esc(PNAME[ib.protocol]) + " · " + ib.transport.toUpperCase() + (ib.security === "tls" ? " · TLS" : "") + " · " + ib.port + "</small></span></label>";
    }).join("") + "</div>";
  }
  function userForm(u, done) {
    var edit = !!u;
    var sel = edit ? u.inbounds : state.inbounds.filter(function (i) { return i.enabled; }).map(function (i) { return i.id; });
    var body = N.el('<div class="form-grid">' +
      '<div class="field"><label>' + esc(t("name")) + '</label><input class="input" id="fName" maxlength="40" value="' + esc(edit ? u.name : "") + '" placeholder="user1"></div>' +
      (edit ? "" : '<div class="field"><label>' + esc(t("count")) + '</label><input class="input" id="fCount" type="number" min="1" max="100" value="1"><span class="hint">' + esc(t("count_hint")) + "</span></div>") +
      '<div class="field"><label>' + esc(t("days")) + '</label><input class="input" id="fDays" type="number" min="0" inputmode="numeric" value="' + (edit ? "" : "30") + '" placeholder="' + (edit ? (u.expire ? N.num(u.days_left) : "0") : "") + '"><span class="hint">' + esc(t("days_hint")) + (edit ? " · " + esc(t("remaining")) + ": " + (u.expire ? N.num(u.days_left) : "\u221e") : "") + '</span></div>' +
      '<div class="field"><label>' + esc(t("gb")) + '</label><input class="input" id="fGb" type="number" min="0" step="any" inputmode="decimal" value="' + (edit ? (u.total ? +(u.total / 1073741824).toFixed(2) : 0) : "50") + '"><span class="hint">' + esc(t("gb_hint")) + "</span></div>" +
      '<div class="field full"><label>' + esc(t("note")) + '</label><input class="input" id="fNote" maxlength="200" value="' + esc(edit ? u.note : "") + '"></div>' +
      '<div class="field full"><div class="row between"><label class="lbl">' + esc(t("sub_enable")) + '</label><label class="switch"><input type="checkbox" id="fDyn"' + (!edit || u.dynamic ? " checked" : "") + '><span></span></label></div></div>' +
      '<div class="field full"><label>' + esc(t("select_inbounds")) + '</label><span class="hint">' + esc(t("select_inbounds_hint")) + "</span><div id=\"fIbs\">" + pickList(sel) + "</div></div></div>");
    N.modal({
      title: edit ? t("edit_user") : t("create_user"), cls: "wide", body: body,
      buttons: [{ text: t("cancel"), onclick: function (a) { a.close(); } },
        { html: N.icon("check") + esc(edit ? t("save") : t("create_user")), cls: "primary", onclick: function (a, btn) {
          var ids = N.$$("#fIbs input:checked", body).map(function (i) { return +i.value; });
          var d = { name: $("#fName", body).value, gb: +$("#fGb", body).value || 0, note: $("#fNote", body).value, dynamic: $("#fDyn", body).checked, inbounds: ids };
          var days = $("#fDays", body).value;
          if (!edit) { d.days = +days || 0; d.count = +$("#fCount", body).value || 1; }
          else if (days !== "") d.days = +days;
          var p = edit ? N.put("/api/clients/" + u.id, d) : N.post("/api/clients", d);
          N.busy(btn, p).then(function (r) {
            a.close(); N.toast(edit ? t("saved") : (r.clients.length > 1 ? N.num(r.clients.length) + " " + t("batch_created") : t("created"))); N.warn(r.warnings);
            if (!edit && r.clients.length === 1) { done(); userView(r.clients[0].id, done); } else done();
          }, fail);
        } }]
    });
  }
  function userView(id, done) {
    N.get("/api/clients/" + id).then(function (r) {
      var u = r.client, rng = "24h";
      var p = u.total ? N.pct(u.used, u.total) : 0;
      var body = N.el("<div></div>");
      body.innerHTML =
        '<div class="row between"><div class="uname"><div class="avatar">' + esc((u.name[0] || "?").toUpperCase()) + "</div><div><b style=\"font-size:16px\">" + esc(u.name) + "</b><small>" + statusBadge(u) + "</small></div></div>" +
        '<div class="row"><button class="btn sm" data-x="reset">' + N.icon("refresh") + esc(t("reset_traffic")) + '</button><button class="btn sm" data-x="extend">' + N.icon("clock") + esc(t("extend")) + "</button></div></div>" +
        '<div class="grid g4" style="gap:12px">' + mini(t("used"), '<span class="ltr">' + N.bytes(u.used) + "</span>") + mini(t("total_vol"), u.total ? '<span class="ltr">' + N.bytes(u.total) + "</span>" : "\u221e") +
        mini(t("download"), '<span class="ltr">' + N.bytes(u.down) + "</span>") + mini(t("expire"), u.expire ? N.num(u.days_left) + " " + esc(t("day")) : esc(t("never"))) + "</div>" +
        '<div class="bar ' + (p > 90 ? "bad" : p > 70 ? "warn" : "") + '"><i style="width:' + (u.total ? p : 0) + '%"></i></div>' +
        '<div><div class="row between" style="margin-bottom:8px"><b>' + esc(t("user_traffic_chart")) + '</b><span class="seg" id="uRng">' + [["24h", "last24"], ["7d", "last7"], ["30d", "last30"]].map(function (x) { return '<button data-r="' + x[0] + '" class="' + (x[0] === rng ? "on" : "") + '">' + esc(t(x[1])) + "</button>"; }).join("") + '</span></div><div class="legend" style="margin-bottom:6px"><span><i style="background:#22d3ee"></i>' + esc(t("download")) + '</span><span><i style="background:#7c5cff"></i>' + esc(t("upload")) + '</span></div><div class="chart" id="uChart"></div></div>' +
        (u.sub_url ? "<div><b>" + esc(t("sub_link")) + '</b><div class="row" style="margin-top:8px;align-items:stretch;flex-wrap:nowrap"><div class="grow" style="min-width:0"><div class="copybox"><code>' + esc(u.sub_url) + '</code><button class="btn sm primary" data-x="csub">' + N.icon("copy") + esc(t("copy")) + '</button><a class="btn sm" href="' + esc(u.sub_url) + '?format=html" target="_blank" rel="noopener">' + N.icon("eye") + "</a></div></div></div></div>" : "") +
        '<div><b>' + esc(t("config_list")) + '</b><div id="cfgs" style="display:flex;flex-direction:column;gap:10px;margin-top:10px"></div></div>';
      var m = N.modal({ title: u.name, cls: "wide", body: body, onclose: function () { if (done) done(); }, noFocus: true });
      function loadChart() { N.get("/api/traffic?client=" + id + "&range=" + rng).then(function (d) { var h = $("#uChart", body); if (h) N.areaChart(h, d, { height: 220 }); }, fail); }
      loadChart();
      N.$$("#uRng button", body).forEach(function (b) { b.onclick = function () { rng = b.getAttribute("data-r"); N.$$("#uRng button", body).forEach(function (x) { x.classList.toggle("on", x === b); }); loadChart(); }; });
      var cf = $("#cfgs", body);
      if (!r.configs.length) cf.innerHTML = '<div class="dim">-</div>';
      r.configs.forEach(function (c, i) {
        var row = N.el('<div class="cfg"><span class="dot ' + (c.up ? "on" : "bad") + '" title="' + esc(c.up ? t("port_open") : t("port_closed")) + '"></span><div class="info"><b>' + esc(c.name) + '</b><small class="ltr">' + esc(PNAME[c.protocol]) + " · " + c.network.toUpperCase() + (c.security === "tls" ? " · TLS" : "") + " · " + c.port + '</small></div><div class="btns"></div></div>');
        var bt = $(".btns", row);
        if (c.link) bt.appendChild(act("copy", t("copy"), function () { N.copy(c.link); }));
        if (c.qr) bt.appendChild(act("qr", t("qr"), function () { showQr("/api/clients/" + id + "/qr/" + i, c.name, c.link); }));
        if (c.file) { var a = act("download", t("download_file"), null); a.href = N.prefix + "/api/clients/" + id + "/file/" + c.inbound_id; a.setAttribute("download", ""); bt.appendChild(a); }
        cf.appendChild(row);
      });
      body.addEventListener("click", function (e) {
        var b = e.target.closest("[data-x]"); if (!b) return; var x = b.getAttribute("data-x");
        if (x === "csub") N.copy(u.sub_url);
        else if (x === "reset") N.confirm(t("confirm_reset"), t("reset_traffic")).then(function (ok) { if (ok) N.post("/api/clients/" + id + "/reset").then(function (r2) { N.toast(t("done")); N.warn(r2.warnings); m.close(); userView(id, done); }, fail); });
        else if (x === "extend") N.prompt(t("extend_days"), 30).then(function (d) { if (d) N.post("/api/clients/" + id + "/extend", { days: +d }).then(function (r2) { N.toast(t("done")); N.warn(r2.warnings); m.close(); userView(id, done); }, fail); });
      });
    }, fail);
  }
  function mini(l, v) { return '<div class="stat"><small>' + esc(l) + "</small><b>" + v + "</b></div>"; }
  function act(ic, title, fn) {
    var b = document.createElement(fn ? "button" : "a"); b.className = "btn icon sm"; if (fn) b.type = "button"; b.title = title; b.innerHTML = N.icon(ic); if (fn) b.onclick = fn; return b;
  }
  function showQr(url, title, link) {
    fetch(N.prefix + url, { credentials: "same-origin", headers: { "X-Nova": "1" } }).then(function (r) { return r.ok ? r.text() : Promise.reject(new Error(t("no_qr"))); }).then(function (svg) {
      var body = N.el('<div style="display:flex;flex-direction:column;align-items:center;gap:14px"><div class="qrbox" style="width:240px;height:240px"></div></div>');
      $(".qrbox", body).innerHTML = svg;
      if (link) { var cb = N.el('<div class="copybox" style="width:100%"><code></code><button class="btn sm primary">' + N.icon("copy") + esc(t("copy")) + "</button></div>"); $("code", cb).textContent = link.length > 70 ? link.slice(0, 70) + "..." : link; $("button", cb).onclick = function () { N.copy(link); }; body.appendChild(cb); }
      N.modal({ title: title, cls: "slim", body: body, noFocus: true });
    }).catch(fail);
  }

  /* ================= inbounds ================= */
  function pInbounds(v) {
    N.get("/api/inbounds").then(function (r) {
      if (state.route !== "inbounds") return;
      state.inbounds = r.inbounds;
      v.innerHTML = '<div class="page"><div class="row between"><div class="note info grow" style="padding:10px 14px">' + N.icon("shield").replace("<svg", '<svg width="16" height="16" style="stroke:currentColor;fill:none;stroke-width:2;vertical-align:-3px"') + " " + esc(t("std_blocked")) + '</div><button class="btn primary" id="addI">' + N.icon("plus") + esc(t("add_inbound")) + '</button></div><div class="grid g-cards" id="ibGrid"></div></div>';
      $("#addI").onclick = function () { inboundForm(null, function () { pInbounds(v); }); };
      var g = $("#ibGrid");
      if (!r.inbounds.length) g.innerHTML = '<div class="card empty" style="grid-column:1/-1">' + N.icon("plug") + "<div>" + esc(t("no_inbounds_msg")) + "</div></div>";
      r.inbounds.forEach(function (ib) {
        var c = N.el('<div class="card ib hover"><div class="head"><b class="grow">' + esc(ib.name) + "</b>" + pchip(ib.protocol) +
          '<label class="switch"><input type="checkbox"' + (ib.enabled ? " checked" : "") + '><span></span></label></div><div class="port">' + ib.port + '</div><div class="chips">' + netchips(ib) + "</div>" +
          '<div class="stats"><span>' + N.icon("users").replace("<svg", '<svg width="14" height="14" style="stroke:currentColor;fill:none;stroke-width:2;vertical-align:-2px"') + " <b>" + N.num(ib.users) + "</b> " + esc(t("users_n")) + "</span></div>" +
          '<div class="acts"><button class="btn sm grow" data-a="e">' + N.icon("edit") + esc(t("edit")) + '</button><button class="btn sm danger icon" data-a="d">' + N.icon("trash") + "</button></div></div>");
        $("input", c).onchange = function () { N.put("/api/inbounds/" + ib.id, { enabled: this.checked }).then(function (x) { N.toast(t("saved")); N.warn(x.warnings); pInbounds(v); }, function (e) { fail(e); pInbounds(v); }); };
        $("[data-a=e]", c).onclick = function () { inboundForm(ib, function () { pInbounds(v); }); };
        $("[data-a=d]", c).onclick = function () { N.confirm(t("confirm_delete"), t("delete"), true).then(function (ok) { if (ok) N.del("/api/inbounds/" + ib.id).then(function (x) { N.toast(t("deleted")); N.warn(x.warnings); pInbounds(v); }, fail); }); };
        g.appendChild(c);
      });
    }, fail);
  }
  var NETS = { vless: ["tcp", "ws", "grpc", "kcp"], vmess: ["tcp", "ws", "grpc", "kcp"], trojan: ["tcp", "ws", "grpc"], wireguard: ["udp"], openvpn: ["udp", "tcp"] };
  function inboundForm(ib, done) {
    var edit = !!ib;
    var cur = ib || { protocol: "vless", network: "tcp", security: "tls", port: 0, path: "", host: "", name: "", enabled: true };
    var body = N.el('<div class="form-grid">' +
      '<div class="field"><label>' + esc(t("protocol")) + '</label><select class="select" id="iProto"' + (edit ? " disabled" : "") + ">" + Object.keys(PNAME).map(function (p) { return '<option value="' + p + '"' + (p === cur.protocol ? " selected" : "") + ">" + PNAME[p] + "</option>"; }).join("") + "</select></div>" +
      '<div class="field"><label>' + esc(t("name")) + '</label><input class="input" id="iName" maxlength="40" value="' + esc(cur.name) + '"></div>' +
      '<div class="field"><label>' + esc(t("transport")) + '</label><select class="select" id="iNet"></select></div>' +
      '<div class="field"><label>' + esc(t("security")) + '</label><div class="seg" id="iSec"><button type="button" data-v="tls">TLS</button><button type="button" data-v="none">' + esc(t("none")) + "</button></div></div>" +
      '<div class="field"><label>' + esc(t("port")) + '</label><div class="input-group"><input class="input ltr" id="iPort" type="number" min="1" max="65535" value="' + (cur.port || "") + '"><button type="button" class="btn" id="iRnd">' + N.icon("refresh") + esc(t("random")) + '</button></div><span class="hint" id="iPortHint"></span></div>' +
      '<div class="field" id="fPath"><label>' + esc(t("path")) + '</label><input class="input ltr" id="iPath" value="' + esc(cur.path) + '"></div>' +
      '<div class="field full" id="fHost"><label>' + esc(t("host")) + '</label><input class="input ltr" id="iHost" value="' + esc(cur.host) + '" placeholder="example.com"></div>' +
      '<div class="field full" id="iNote"></div></div>');
    var proto = cur.protocol, sec = cur.security;
    function netVal() { return $("#iNet", body).value; }
    function refresh() {
      proto = $("#iProto", body).value;
      var nets = NETS[proto], sel = $("#iNet", body), prev = sel.value || cur.network;
      sel.innerHTML = nets.map(function (n) { return '<option value="' + n + '">' + ({ tcp: "TCP", udp: "UDP", ws: "WebSocket (TCP)", grpc: "gRPC (TCP)", kcp: "mKCP (UDP)" })[n] + "</option>"; }).join("");
      sel.value = nets.indexOf(prev) >= 0 ? prev : nets[0]; sel.disabled = nets.length === 1;
      var net = netVal(), forced = proto === "wireguard" ? "none" : proto === "openvpn" ? "tls" : proto === "trojan" ? "tls" : net === "kcp" ? "none" : null;
      if (forced) sec = forced;
      N.$$("#iSec button", body).forEach(function (b) { b.classList.toggle("on", b.getAttribute("data-v") === sec); b.disabled = !!forced; });
      var xr = ["vless", "vmess", "trojan"].indexOf(proto) >= 0;
      $("#fPath", body).classList.toggle("hide", !(xr && net !== "tcp"));
      $("#fHost", body).classList.toggle("hide", !(xr && (net === "ws" || sec === "tls")));
      $("#iNote", body).innerHTML = proto === "wireguard" ? '<div class="note info">' + esc(t("wireguard_note")) + "</div>" : proto === "openvpn" ? '<div class="note info">' + esc(t("openvpn_note")) + "</div>" : "";
      check();
    }
    var chk = 0;
    function check() {
      var p = +$("#iPort", body).value, h = $("#iPortHint", body); if (!p) { h.textContent = ""; return; }
      var me = ++chk; h.style.color = ""; h.textContent = t("port_checking");
      var net = ({ udp: "udp", kcp: "udp" })[netVal()] || "tcp";
      N.get("/api/ports/check?port=" + p + "&net=" + net + "&protocol=" + proto + (edit ? "&id=" + ib.id : "")).then(function (r) {
        if (me !== chk) return; h.textContent = r.free ? t("port_free") : t(r.reason === "std_port" ? "std_port" : r.reason === "invalid_port" ? "invalid_port" : "port_in_use"); h.style.color = r.free ? "var(--ok)" : "var(--bad)";
      }, function () {});
    }
    $("#iProto", body).onchange = function () { cur = Object.assign({}, cur, { network: "" }); if (proto !== this.value) sec = this.value === "trojan" ? "tls" : sec; refresh(); };
    $("#iNet", body).onchange = refresh;
    N.$$("#iSec button", body).forEach(function (b) { b.onclick = function () { sec = b.getAttribute("data-v"); refresh(); }; });
    $("#iPort", body).oninput = N.debounce(check, 350);
    $("#iRnd", body).onclick = function () { var n = ({ udp: "udp", kcp: "udp" })[netVal()] || "tcp"; N.get("/api/ports/random?net=" + n).then(function (r) { $("#iPort", body).value = r.port; check(); }, fail); };
    refresh();
    if (!edit) $("#iRnd", body).click();
    N.modal({
      title: edit ? t("edit_inbound") : t("add_inbound"), body: body,
      buttons: [{ text: t("cancel"), onclick: function (a) { a.close(); } }, { html: N.icon("check") + esc(t("save")), cls: "primary", onclick: function (a, btn) {
        var d = { protocol: proto, name: $("#iName", body).value, network: netVal(), security: sec, port: +$("#iPort", body).value, path: $("#iPath", body).value, host: $("#iHost", body).value, enabled: edit ? cur.enabled : true };
        N.busy(btn, edit ? N.put("/api/inbounds/" + ib.id, d) : N.post("/api/inbounds", d)).then(function (r) { a.close(); N.toast(t("saved")); N.warn(r.warnings); done(); }, fail);
      } }]
    });
  }

  /* ================= cores ================= */
  function pCores(v) {
    N.get("/api/cores").then(function (r) {
      if (state.route !== "cores") return;
      var meta = { xray: ["XR", "linear-gradient(135deg,#7c5cff,#4f46e5)"], wireguard: ["WG", "linear-gradient(135deg,#f87171,#dc2626)"], openvpn: ["OV", "linear-gradient(135deg,#fb923c,#ea580c)"] };
      var busy = false;
      v.innerHTML = '<div class="page"><div class="note info">' + esc(t("auto_dl")) + '</div><div class="grid g3" id="coreGrid"></div></div>';
      ["xray", "wireguard", "openvpn"].forEach(function (k) {
        var s = r.cores[k], run = s.job.state === "running"; busy = busy || run;
        var lg = s.job.log.join("\n");
        var c = N.el('<div class="card core hover"><div class="head"><div class="cico" style="background:' + meta[k][1] + '">' + meta[k][0] + '</div><div class="grow"><b style="font-size:16px">' + esc(t("core_" + k)) + '</b><div class="dim" style="font-size:12px">' + (s.installed ? esc(t("installed")) : esc(t("not_installed"))) + '</div></div><span class="badge ' + (s.running ? "active" : s.installed ? "disabled" : "bad") + '">' + esc(s.running ? t("running") : s.installed ? t("stopped") : t("not_installed")) + "</span></div>" +
          '<div class="kv"><span>' + esc(t("version")) + '</span><b class="ltr">' + esc(s.version || "-") + "</b></div>" +
          (lg ? '<div class="logbox">' + esc(lg) + "</div>" : "") +
          '<div class="row">' + (s.installed ? '<button class="btn sm" data-a="update">' + N.icon("download") + esc(t("update")) + '</button><button class="btn sm" data-a="restart">' + N.icon("refresh") + esc(t("restart")) + '</button><button class="btn sm danger" data-a="stop">' + N.icon("power") + esc(t("stop")) + "</button>" : '<button class="btn sm primary" data-a="install">' + N.icon("download") + esc(t("install")) + "</button>") +
          '<button class="btn sm" data-a="log">' + N.icon("term") + esc(t("log")) + "</button></div></div>");
        if (run) N.$$("[data-a]", c).forEach(function (b) { b.disabled = true; });
        N.$$("[data-a]", c).forEach(function (b) {
          b.onclick = function () {
            var a = b.getAttribute("data-a");
            if (a === "log") { N.get("/api/cores/" + k + "/log").then(function (x) { N.modal({ title: t("core_" + k), cls: "wide", body: '<div class="logbox" style="max-height:60vh">' + esc(x.log) + "</div>", noFocus: true }); }, fail); return; }
            N.post("/api/cores/" + k + "/" + a).then(function () { pCores(v); }, fail);
          };
        });
        $("#coreGrid").appendChild(c);
      });
      if (busy) state.timers.push(setTimeout(function () { if (state.route === "cores") pCores(v); }, 2500));
      else every(function () { if (state.route === "cores") pCores(v); }, 15000);
    }, fail);
  }

  /* ================= settings ================= */
  function pSettings(v) {
    N.get("/api/settings").then(function (r) {
      if (state.route !== "settings") return;
      var s = r.settings;
      function f(id, label, val, extra) { return '<div class="field' + ((extra && extra.full) ? " full" : "") + '"><label>' + esc(t(label)) + '</label><input class="input ltr" id="' + id + '" value="' + esc(val == null ? "" : val) + '"' + ((extra && extra.ph) ? ' placeholder="' + esc(extra.ph) + '"' : "") + ((extra && extra.type) ? ' type="' + extra.type + '"' : "") + "></div>"; }
      v.innerHTML = '<div class="page"><div class="grid g2"><div class="card"><h3>' + N.icon("gear") + esc(t("settings")) + '</h3><div class="form-grid">' +
        f("sPort", "panel_port", s.panel_port, { type: "number" }) + f("sPath", "panel_path", s.panel_path) +
        f("sHost", "server_host", s.server_host, { full: true, ph: s.detected_ip || "example.com" }) + f("sSni", "sni", s.sni) + f("sSub", "sub_base", s.sub_base, { ph: "https://sub.example.com/path" }) +
        f("sDns1", "dns", s.dns1) + f("sDns2", "dns", s.dns2) + f("sCert", "tls_cert", s.tls_cert, { full: true, ph: "/etc/letsencrypt/live/example.com/fullchain.pem" }) + f("sKey", "tls_key", s.tls_key, { full: true, ph: "/etc/letsencrypt/live/example.com/privkey.pem" }) +
        f("sGh", "gh_proxy", s.gh_proxy, { full: true, ph: "https://ghproxy.example.com" }) +
        '<div class="field full"><div class="row between"><label class="lbl">' + esc(t("auto_cores")) + '</label><label class="switch"><input type="checkbox" id="sAuto"' + (s.auto_cores ? " checked" : "") + '><span></span></label></div></div>' +
        '<div class="field full"><div class="row between"><label class="lbl">' + esc(t("panel_https")) + '</label><label class="switch"><input type="checkbox" id="sHttps"' + (s.panel_https ? " checked" : "") + '><span></span></label></div></div></div>' +
        '<div class="row" style="margin-top:18px"><button class="btn primary" id="sSave">' + N.icon("check") + esc(t("save")) + "</button>" + (s.detected_ip ? '<span class="dim">' + esc(t("detected_ip")) + ': <span class="ltr">' + esc(s.detected_ip) + "</span></span>" : "") + "</div></div>" +
        '<div class="card"><h3>' + N.icon("shield") + esc(t("change_password")) + '</h3><div class="form-grid">' + f("pUser", "username", s.username, { full: true }) + f("pCur", "current_pw", "", { type: "password" }) + f("pNew", "new_pw", "", { type: "password" }) +
        '</div><div class="row" style="margin-top:18px"><button class="btn primary" id="pSave">' + N.icon("check") + esc(t("save")) + "</button></div></div></div></div>";
      $("#sSave").onclick = function () {
        var d = { panel_port: +$("#sPort").value, panel_path: $("#sPath").value, server_host: $("#sHost").value, sni: $("#sSni").value, sub_base: $("#sSub").value, dns1: $("#sDns1").value, dns2: $("#sDns2").value, tls_cert: $("#sCert").value, tls_key: $("#sKey").value, gh_proxy: $("#sGh").value, auto_cores: $("#sAuto").checked, panel_https: $("#sHttps").checked };
        N.busy(this, N.put("/api/settings", d)).then(function (x) {
          N.toast(t("saved")); N.warn(x.warnings);
          if (x.restart) {
            var url = location.protocol.replace(/:$/, "") === "https" || d.panel_https ? "https" : "http";
            url = (d.panel_https ? "https" : "http") + "://" + location.hostname + ":" + x.panel_port + "/" + x.panel_path + "/";
            N.modal({ title: t("settings"), cls: "slim", sticky: true, body: "<div>" + esc(t("panel_restart")) + '</div><div class="copybox"><code>' + esc(url) + "</code></div>", buttons: [{ text: t("open"), cls: "primary", onclick: function () { location.href = url; } }] });
            setTimeout(function () { location.href = url; }, 5000);
          }
        }, fail);
      };
      $("#pSave").onclick = function () {
        N.busy(this, N.post("/api/password", { username: $("#pUser").value, current: $("#pCur").value, new: $("#pNew").value })).then(function () { N.toast(t("saved")); $("#pCur").value = ""; $("#pNew").value = ""; }, fail);
      };
    }, fail);
  }

  /* ================= boot ================= */
  function boot() { shell(); window.addEventListener("hashchange", function () { route(); }); route(); }
  document.addEventListener("DOMContentLoaded", boot);
})();
