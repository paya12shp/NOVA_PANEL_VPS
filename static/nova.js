/* Nova Panel - shared helpers: i18n, api, formatting, charts, toast, modal */
(function () {
  "use strict";
  var N = window.NOVA = window.NOVA || {};
  var PREFIX = (document.documentElement.getAttribute("data-prefix") || "").replace(/\/$/, "");
  N.prefix = PREFIX;

  /* ---------------- storage ---------------- */
  N.store = {
    get: function (k, d) { try { var v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
    set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  };

  /* ---------------- i18n ---------------- */
  var D = {
    fa: {
      app: "نوا پنل", dashboard: "داشبورد", users: "کاربران", inbounds: "پورت‌ها و پروتکل‌ها", cores: "هسته‌ها", settings: "تنظیمات",
      logout: "خروج", login: "ورود", username: "نام کاربری", password: "رمز عبور", loginSub: "ورود به پنل مدیریت",
      bad_login: "نام کاربری یا رمز عبور اشتباه است", rate_limited: "تلاش‌های زیاد؛ کمی بعد دوباره امتحان کنید",
      unauthorized: "نشست شما منقضی شده است", csrf: "درخواست نامعتبر", not_found: "پیدا نشد", server_error: "خطای داخلی سرور",
      invalid_port: "پورت نامعتبر است", std_port: "پورت استاندارد مجاز نیست، پورت دیگری انتخاب کنید",
      port_in_use: "این پورت قبلاً استفاده شده است", no_inbounds: "حداقل یک پورت/پروتکل انتخاب کنید",
      invalid_value: "مقدار نامعتبر", wg_single: "فقط یک ورودی WireGuard پشتیبانی می‌شود", too_many: "تعداد زیاد است",
      busy: "این هسته در حال پردازش است", weak_password: "رمز جدید حداقل ۶ کاراکتر باشد", no_qr: "QR در دسترس نیست",
      total_users: "کل کاربران", active_users: "فعال", online_now: "آنلاین", total_traffic: "کل ترافیک", today_traffic: "ترافیک ۲۴ ساعت",
      upload: "آپلود", download: "دانلود", traffic: "ترافیک", usage: "مصرف", last24: "۲۴ ساعت", last7: "۷ روز", last30: "۳۰ روز",
      system: "سیستم", cpu: "پردازنده", ram: "حافظه", disk: "دیسک", uptime: "آپتایم", load: "بار", netspeed: "سرعت شبکه",
      top_users: "پرمصرف‌ترین کاربران", protocols: "پروتکل‌ها", cores_state: "وضعیت هسته‌ها",
      add_user: "کاربر جدید", create_user: "ساخت کاربر", edit_user: "ویرایش کاربر", name: "نام", days: "تعداد روز", gb: "حجم (گیگابایت)",
      unlimited: "نامحدود", days_hint: "۰ = بدون انقضا", gb_hint: "۰ = نامحدود", count: "تعداد", count_hint: "ساخت دسته‌ای",
      note: "یادداشت", sub_enable: "ساخت لینک سابسکریپشن (Subscription)", select_inbounds: "پورت‌ها / پروتکل‌ها",
      select_inbounds_hint: "کانفیگ‌های کاربر از روی همین موارد ساخته می‌شود",
      status: "وضعیت", expire: "انقضا", actions: "عملیات", config: "کانفیگ‌ها", sub_link: "لینک سابسکریپشن",
      active: "فعال", expired: "منقضی", limited: "حجم تمام", disabled: "غیرفعال", online: "آنلاین", offline: "آفلاین",
      remaining: "مانده", day: "روز", days_left: "روز مانده", never: "بدون انقضا", used: "مصرف شده", of: "از", left: "باقی‌مانده",
      copy: "کپی", copied: "کپی شد", copy_fail: "کپی نشد", qr: "کد QR", download_file: "دانلود فایل", open: "باز کردن",
      reset_traffic: "ریست ترافیک", extend: "تمدید", enable: "فعال‌سازی", disable: "غیرفعال‌سازی", delete: "حذف", edit: "ویرایش",
      confirm_delete: "این مورد حذف شود؟ این کار قابل بازگشت نیست.", confirm_reset: "ترافیک مصرفی صفر شود؟",
      extend_days: "چند روز تمدید شود؟", cancel: "انصراف", save: "ذخیره", close: "بستن", saved: "ذخیره شد", created: "ساخته شد", deleted: "حذف شد",
      done: "انجام شد", search: "جستجو...", no_users: "هنوز کاربری ساخته نشده", no_users_sub: "اولین کاربر را بسازید",
      no_inbounds_msg: "هیچ پورتی تعریف نشده است", user_traffic_chart: "نمودار مصرف کاربر",
      add_inbound: "پورت جدید", edit_inbound: "ویرایش پورت", protocol: "پروتکل", transport: "ترنسپورت", security: "امنیت", port: "پورت",
      random: "تصادفی", path: "مسیر / Service / Seed", host: "Host / SNI", udp: "UDP", tcp: "TCP", tls: "TLS", none: "بدون TLS",
      port_free: "پورت آزاد است", port_checking: "در حال بررسی...", std_blocked: "پورت‌های استاندارد (OpenVPN 1194 / WireGuard 51820) مجاز نیستند",
      core_xray: "Xray-core", core_wireguard: "WireGuard", core_openvpn: "OpenVPN", installed: "نصب شده", not_installed: "نصب نشده",
      running: "در حال اجرا", stopped: "متوقف", version: "نسخه", install: "نصب", update: "به‌روزرسانی", restart: "ری‌استارت", stop: "توقف", log: "لاگ",
      installing: "در حال پردازش...", auto_dl: "هسته‌ها به صورت خودکار دانلود و نصب می‌شوند",
      panel_port: "پورت پنل", panel_path: "مسیر پنل", panel_https: "HTTPS برای پنل", server_host: "آدرس سرور (دامنه یا IP)",
      sni: "SNI پیش‌فرض", dns: "DNS", sub_base: "آدرس پایه سابسکریپشن", tls_cert: "مسیر فایل Certificate", tls_key: "مسیر فایل Private Key",
      gh_proxy: "پروکسی گیت‌هاب", auto_cores: "دانلود خودکار هسته‌ها", change_password: "تغییر رمز عبور", current_pw: "رمز فعلی", new_pw: "رمز جدید",
      panel_restart: "پنل با تنظیمات جدید دوباره راه‌اندازی می‌شود. آدرس جدید:", detected_ip: "IP شناسایی‌شده",
      warnings: "هشدار", loading: "در حال بارگذاری...", error: "خطا", yes: "بله", no: "خیر",
      sub_title: "اشتراک شما", config_list: "کانفیگ‌های شما", ping: "پینگ", ping_ms: "تأخیر تا سرور", measuring: "در حال اندازه‌گیری...",
      test_all: "تست همه", expires_in: "انقضا", created_at: "تاریخ ساخت", remaining_vol: "حجم باقی‌مانده", total_vol: "حجم کل",
      sub_import: "آدرس سابسکریپشن را در برنامه‌ی خود اضافه کنید", conn_up: "سرور در دسترس", conn_down: "سرور پاسخ نمی‌دهد",
      acct_inactive: "این اشتراک فعال نیست", protocols_hint: "برنامه‌های پیشنهادی", usage_chart: "نمودار مصرف",
      today: "امروز", config_ping: "پینگ کانفیگ", measure: "اندازه‌گیری", port_open: "پورت باز", port_closed: "پورت بسته",
      no_traffic: "هنوز ترافیکی ثبت نشده", batch_created: "کاربر ساخته شد", tls_self: "گواهی self-signed است؛ در کلاینت allowInsecure فعال شده",
      lang: "English", server: "سرور", total: "کل", lastseen: "آخرین اتصال", never_seen: "هرگز", users_n: "کاربر", enabled: "فعال",
      mgmt: "مدیریت", refresh: "بروزرسانی", wireguard_note: "WireGuard فقط UDP است", openvpn_note: "OpenVPN با TLS و گواهی اختصاصی هر کاربر"
    },
    en: {
      app: "Nova Panel", dashboard: "Dashboard", users: "Users", inbounds: "Ports & Protocols", cores: "Cores", settings: "Settings",
      logout: "Logout", login: "Sign in", username: "Username", password: "Password", loginSub: "Sign in to the admin panel",
      bad_login: "Wrong username or password", rate_limited: "Too many attempts, try again later",
      unauthorized: "Session expired", csrf: "Bad request", not_found: "Not found", server_error: "Internal server error",
      invalid_port: "Invalid port", std_port: "Standard port is not allowed, choose another one",
      port_in_use: "This port is already in use", no_inbounds: "Select at least one port/protocol",
      invalid_value: "Invalid value", wg_single: "Only one WireGuard inbound is supported", too_many: "Too many items",
      busy: "This core is already being processed", weak_password: "New password must be at least 6 characters", no_qr: "QR not available",
      total_users: "Total users", active_users: "Active", online_now: "Online", total_traffic: "Total traffic", today_traffic: "Last 24h traffic",
      upload: "Upload", download: "Download", traffic: "Traffic", usage: "Usage", last24: "24h", last7: "7d", last30: "30d",
      system: "System", cpu: "CPU", ram: "RAM", disk: "Disk", uptime: "Uptime", load: "Load", netspeed: "Network speed",
      top_users: "Top users", protocols: "Protocols", cores_state: "Core status",
      add_user: "New user", create_user: "Create user", edit_user: "Edit user", name: "Name", days: "Days", gb: "Data (GB)",
      unlimited: "Unlimited", days_hint: "0 = no expiry", gb_hint: "0 = unlimited", count: "Count", count_hint: "Bulk create",
      note: "Note", sub_enable: "Create subscription link", select_inbounds: "Ports / protocols",
      select_inbounds_hint: "User configs are generated from these",
      status: "Status", expire: "Expiry", actions: "Actions", config: "Configs", sub_link: "Subscription link",
      active: "Active", expired: "Expired", limited: "Data used up", disabled: "Disabled", online: "Online", offline: "Offline",
      remaining: "left", day: "day", days_left: "days left", never: "No expiry", used: "Used", of: "of", left: "left",
      copy: "Copy", copied: "Copied", copy_fail: "Copy failed", qr: "QR code", download_file: "Download file", open: "Open",
      reset_traffic: "Reset traffic", extend: "Extend", enable: "Enable", disable: "Disable", delete: "Delete", edit: "Edit",
      confirm_delete: "Delete this item? This cannot be undone.", confirm_reset: "Reset used traffic to zero?",
      extend_days: "Extend by how many days?", cancel: "Cancel", save: "Save", close: "Close", saved: "Saved", created: "Created", deleted: "Deleted",
      done: "Done", search: "Search...", no_users: "No users yet", no_users_sub: "Create your first user",
      no_inbounds_msg: "No ports defined", user_traffic_chart: "User traffic chart",
      add_inbound: "New port", edit_inbound: "Edit port", protocol: "Protocol", transport: "Transport", security: "Security", port: "Port",
      random: "Random", path: "Path / Service / Seed", host: "Host / SNI", udp: "UDP", tcp: "TCP", tls: "TLS", none: "No TLS",
      port_free: "Port is free", port_checking: "Checking...", std_blocked: "Standard ports (OpenVPN 1194 / WireGuard 51820) are not allowed",
      core_xray: "Xray-core", core_wireguard: "WireGuard", core_openvpn: "OpenVPN", installed: "Installed", not_installed: "Not installed",
      running: "Running", stopped: "Stopped", version: "Version", install: "Install", update: "Update", restart: "Restart", stop: "Stop", log: "Log",
      installing: "Working...", auto_dl: "Cores are downloaded and installed automatically",
      panel_port: "Panel port", panel_path: "Panel path", panel_https: "HTTPS for panel", server_host: "Server address (domain or IP)",
      sni: "Default SNI", dns: "DNS", sub_base: "Subscription base URL", tls_cert: "Certificate file path", tls_key: "Private key file path",
      gh_proxy: "GitHub proxy", auto_cores: "Auto-download cores", change_password: "Change password", current_pw: "Current password", new_pw: "New password",
      panel_restart: "The panel restarts with the new settings. New address:", detected_ip: "Detected IP",
      warnings: "Warning", loading: "Loading...", error: "Error", yes: "Yes", no: "No",
      sub_title: "Your subscription", config_list: "Your configs", ping: "Ping", ping_ms: "Latency to server", measuring: "Measuring...",
      test_all: "Test all", expires_in: "Expires", created_at: "Created", remaining_vol: "Remaining data", total_vol: "Total data",
      sub_import: "Add the subscription URL to your app", conn_up: "Server reachable", conn_down: "Server not responding",
      acct_inactive: "This subscription is not active", protocols_hint: "Recommended apps", usage_chart: "Usage chart",
      today: "Today", config_ping: "Config ping", measure: "Measure", port_open: "Port open", port_closed: "Port closed",
      no_traffic: "No traffic recorded yet", batch_created: "users created", tls_self: "Self-signed certificate; allowInsecure is enabled in the client",
      lang: "فارسی", server: "Server", total: "Total", lastseen: "Last seen", never_seen: "Never", users_n: "users", enabled: "Enabled",
      mgmt: "Manage", refresh: "Refresh", wireguard_note: "WireGuard is UDP only", openvpn_note: "OpenVPN with TLS and a unique certificate per user"
    }
  };
  var lang = N.store.get("nova_lang", "fa");
  if (!D[lang]) lang = "fa";
  N.lang = function () { return lang; };
  N.t = function (k) { return (D[lang] && D[lang][k]) || D.en[k] || k; };
  N.err = function (code, msg) { var m = D[lang][code]; return m || msg || code || N.t("error"); };
  N.applyLang = function (root) {
    var h = document.documentElement;
    h.lang = lang; h.dir = lang === "fa" ? "rtl" : "ltr";
    (root || document).querySelectorAll("[data-i]").forEach(function (e) { e.textContent = N.t(e.getAttribute("data-i")); });
    (root || document).querySelectorAll("[data-ph]").forEach(function (e) { e.setAttribute("placeholder", N.t(e.getAttribute("data-ph"))); });
    (root || document).querySelectorAll("[data-ti]").forEach(function (e) { e.setAttribute("title", N.t(e.getAttribute("data-ti"))); });
  };
  N.setLang = function (l, cb) { lang = l; N.store.set("nova_lang", l); N.applyLang(); if (cb) cb(); };
  N.toggleLang = function (cb) { N.setLang(lang === "fa" ? "en" : "fa", cb); };

  /* ---------------- helpers ---------------- */
  N.$ = function (s, r) { return (r || document).querySelector(s); };
  N.$$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  N.esc = function (s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); };
  N.el = function (html) { var t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstChild; };
  var digitsFa = "۰۱۲۳۴۵۶۷۸۹";
  N.num = function (s) { s = String(s); return lang === "fa" ? s.replace(/\d/g, function (d) { return digitsFa[d]; }) : s; };
  N.bytes = function (b, dec) {
    b = Number(b) || 0; var u = ["B", "KB", "MB", "GB", "TB", "PB"], i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    var d = dec != null ? dec : (b >= 100 || i === 0 ? 0 : b >= 10 ? 1 : 2);
    return b.toFixed(d) + " " + u[i];
  };
  N.speed = function (b) { return N.bytes(b, 1) + "/s"; };
  N.pct = function (a, b) { return b > 0 ? Math.min(100, Math.round(a * 100 / b)) : 0; };
  N.dur = function (s) {
    s = Math.floor(s); var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    var dl = lang === "fa" ? "ر" : "d", hl = lang === "fa" ? "س" : "h", ml = lang === "fa" ? "د" : "m";
    return d ? d + dl + " " + h + hl : h ? h + hl + " " + m + ml : m + ml;
  };
  N.date = function (ts) {
    if (!ts) return "-";
    try { return new Date(ts * 1000).toLocaleDateString(lang === "fa" ? "fa-IR-u-ca-persian" : "en-GB", { year: "numeric", month: "short", day: "numeric" }); }
    catch (e) { return new Date(ts * 1000).toISOString().slice(0, 10); }
  };
  N.datetime = function (ts) {
    if (!ts) return "-";
    try { return new Date(ts * 1000).toLocaleString(lang === "fa" ? "fa-IR-u-ca-persian" : "en-GB", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); }
    catch (e) { return new Date(ts * 1000).toISOString(); }
  };
  N.clock = function (ts) {
    try { return new Date(ts * 1000).toLocaleTimeString(lang === "fa" ? "fa-IR" : "en-GB", { hour: "2-digit", minute: "2-digit" }); }
    catch (e) { return ""; }
  };
  N.debounce = function (fn, ms) { var t; return function () { var a = arguments, c = this; clearTimeout(t); t = setTimeout(function () { fn.apply(c, a); }, ms); }; };

  N.copy = function (text) {
    function fallback() {
      var ta = document.createElement("textarea"); ta.value = text; ta.style.cssText = "position:fixed;opacity:0;top:0;left:0";
      document.body.appendChild(ta); ta.focus(); ta.select(); var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) {}
      ta.remove(); return ok;
    }
    var done = function (ok) { N.toast(ok ? N.t("copied") : N.t("copy_fail"), ok ? "" : "err"); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(fallback()); });
    } else done(fallback());
  };

  /* ---------------- api ---------------- */
  N.api = function (method, url, body, opts) {
    opts = opts || {};
    var init = { method: method, credentials: "same-origin", headers: { "X-Nova": "1" } };
    if (body !== undefined && body !== null) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(body); }
    return fetch(PREFIX + url, init).then(function (r) {
      return r.text().then(function (txt) {
        var j; try { j = JSON.parse(txt); } catch (e) { j = { ok: false, code: "server_error", msg: txt.slice(0, 120) }; }
        if (r.status === 401 && !opts.noRedirect) { location.reload(); }
        if (!j.ok) { var e = new Error(N.err(j.code, j.msg)); e.code = j.code; throw e; }
        return j;
      });
    });
  };
  N.get = function (u, o) { return N.api("GET", u, null, o); };
  N.post = function (u, b, o) { return N.api("POST", u, b || {}, o); };
  N.put = function (u, b) { return N.api("PUT", u, b || {}); };
  N.del = function (u) { return N.api("DELETE", u, {}); };

  /* ---------------- toast ---------------- */
  N.toast = function (msg, kind) {
    var box = N.$(".toasts");
    if (!box) { box = document.createElement("div"); box.className = "toasts"; document.body.appendChild(box); }
    var t = document.createElement("div"); t.className = "toast " + (kind || ""); t.textContent = msg; box.appendChild(t);
    setTimeout(function () { t.classList.add("out"); setTimeout(function () { t.remove(); }, 320); }, kind === "err" ? 5200 : 2800);
  };
  N.warn = function (list) { (list || []).forEach(function (w) { N.toast(w, "warn"); }); };

  /* ---------------- icons ---------------- */
  N.icon = function (n) {
    var P = {
      grid: '<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
      users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
      plug: '<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a6 6 0 0 1-12 0V8z"/>',
      cpu: '<rect x="4" y="4" width="16" height="16" rx="3"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
      gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
      logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>',
      plus: '<path d="M12 5v14M5 12h14"/>',
      copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
      qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v1M14 20h1M17 20h4v-3"/>',
      trash: '<path d="M3 6h18"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>',
      edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
      x: '<path d="M18 6L6 18M6 6l12 12"/>',
      check: '<path d="M20 6L9 17l-5-5"/>',
      download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5"/><path d="M12 15V3"/>',
      up: '<path d="M12 19V5"/><path d="M5 12l7-7 7 7"/>',
      down: '<path d="M12 5v14"/><path d="M19 12l-7 7-7-7"/>',
      refresh: '<path d="M23 4v6h-6"/><path d="M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
      power: '<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><path d="M12 2v10"/>',
      pulse: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
      globe: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
      link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
      clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
      shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
      term: '<path d="M4 17l6-6-6-6"/><path d="M12 19h8"/>',
      eye: '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
      bolt: '<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>',
      box: '<path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.27 6.96L12 12.01l8.73-5.05M12 22.08V12"/>'
    };
    return '<svg viewBox="0 0 24 24" aria-hidden="true">' + (P[n] || "") + "</svg>";
  };
  N.logoSvg = '<svg viewBox="0 0 24 24"><path d="M12 2l2.4 6.6L21 11l-6.6 2.4L12 20l-2.4-6.6L3 11l6.6-2.4z"/><path d="M19 3v3M17.5 4.5h3"/></svg>';

  /* ---------------- modal ---------------- */
  N.modal = function (o) {
    var ov = N.el('<div class="overlay"><div class="modal ' + (o.cls || "") + '" role="dialog" aria-modal="true"><div class="mh"><h2></h2>' +
      '<button class="btn icon sm" type="button" data-x aria-label="close">' + N.icon("x") + '</button></div><div class="mb"></div><div class="mf"></div></div></div>');
    N.$("h2", ov).textContent = o.title || "";
    var mb = N.$(".mb", ov), mf = N.$(".mf", ov);
    if (typeof o.body === "string") mb.innerHTML = o.body; else if (o.body) mb.appendChild(o.body);
    (o.buttons || []).forEach(function (b) {
      var bt = document.createElement("button"); bt.type = "button"; bt.className = "btn " + (b.cls || ""); bt.innerHTML = b.html || N.esc(b.text || "");
      bt.onclick = function () { if (b.onclick) b.onclick(api, bt); };
      mf.appendChild(bt);
    });
    if (!(o.buttons || []).length) mf.remove();
    var api = {
      el: ov, body: mb,
      close: function () { document.removeEventListener("keydown", key); ov.remove(); if (o.onclose) o.onclose(); }
    };
    function key(e) { if (e.key === "Escape") api.close(); }
    N.$("[data-x]", ov).onclick = api.close;
    ov.addEventListener("mousedown", function (e) { if (e.target === ov && !o.sticky) api.close(); });
    document.addEventListener("keydown", key);
    document.body.appendChild(ov);
    var f = N.$("input:not([type=checkbox]),select", mb); if (f && !o.noFocus) setTimeout(function () { f.focus(); }, 60);
    return api;
  };
  N.confirm = function (msg, okText, danger) {
    return new Promise(function (res) {
      var m = N.modal({
        title: N.t("confirm_title") === "confirm_title" ? "?" : N.t("confirm_title"), cls: "slim", body: '<div>' + N.esc(msg) + '</div>',
        onclose: function () { res(false); },
        buttons: [
          { text: N.t("cancel"), onclick: function (a) { res(false); a.close(); } },
          { text: okText || N.t("yes"), cls: danger ? "danger" : "primary", onclick: function (a) { res(true); a.close(); } }
        ]
      });
    });
  };
  N.prompt = function (msg, def) {
    return new Promise(function (res) {
      var done = false;
      var m = N.modal({
        title: msg, cls: "slim", body: '<input class="input" type="number" min="1" inputmode="numeric" value="' + N.esc(def || "") + '">',
        onclose: function () { if (!done) res(null); },
        buttons: [
          { text: N.t("cancel"), onclick: function (a) { a.close(); } },
          { text: N.t("save"), cls: "primary", onclick: function (a) { done = true; res(N.$("input", a.body).value); a.close(); } }
        ]
      });
      N.$("input", m.body).addEventListener("keydown", function (e) { if (e.key === "Enter") { done = true; res(this.value); m.close(); } });
    });
  };
  N.busy = function (btn, p) {
    btn.classList.add("busy");
    return p.then(function (r) { btn.classList.remove("busy"); return r; }, function (e) { btn.classList.remove("busy"); throw e; });
  };

  /* ---------------- charts ---------------- */
  var SVGNS = "http://www.w3.org/2000/svg";
  function niceMax(v) {
    if (v <= 0) return 1;
    var p = Math.pow(1024, Math.floor(Math.log(v) / Math.log(1024)));
    var x = v / p, n = x <= 1 ? 1 : x <= 2 ? 2 : x <= 5 ? 5 : x <= 10 ? 10 : x <= 20 ? 20 : x <= 50 ? 50 : x <= 100 ? 100 : x <= 200 ? 200 : x <= 500 ? 500 : 1024;
    return n * p;
  }
  function smooth(pts) {
    if (pts.length < 2) return "";
    var d = "M" + pts[0][0] + "," + pts[0][1];
    for (var i = 0; i < pts.length - 1; i++) {
      var p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2, t = 0.18;
      d += " C" + (p1[0] + (p2[0] - p0[0]) * t).toFixed(1) + "," + (p1[1] + (p2[1] - p0[1]) * t).toFixed(1) + " " +
        (p2[0] - (p3[0] - p1[0]) * t).toFixed(1) + "," + (p2[1] - (p3[1] - p1[1]) * t).toFixed(1) + " " + p2[0].toFixed(1) + "," + p2[1].toFixed(1);
    }
    return d;
  }
  var gid = 0;
  /* area chart: data = {ts:[], step, up:[], down:[]} */
  N.areaChart = function (host, data, o) {
    o = o || {};
    host.innerHTML = "";
    var W = Math.max(280, host.clientWidth || 600), H = o.height || 240, m = { l: 54, r: 14, t: 14, b: 28 };
    var n = data.ts.length, iw = W - m.l - m.r, ih = H - m.t - m.b;
    var max = 0, i;
    for (i = 0; i < n; i++) max = Math.max(max, data.up[i], data.down[i]);
    var total = data.up.concat(data.down).reduce(function (a, b) { return a + b; }, 0);
    var top = niceMax(max || 1);
    var id = "g" + (++gid);
    var svg = document.createElementNS(SVGNS, "svg");
    svg.setAttribute("viewBox", "0 0 " + W + " " + H); svg.setAttribute("height", H); svg.setAttribute("role", "img");
    var x = function (k) { return m.l + (n === 1 ? iw / 2 : k * iw / (n - 1)); };
    var y = function (v) { return m.t + ih - (v / top) * ih; };
    var h = '<defs>' +
      '<linearGradient id="' + id + 'a" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#22d3ee" stop-opacity=".45"/><stop offset="1" stop-color="#22d3ee" stop-opacity="0"/></linearGradient>' +
      '<linearGradient id="' + id + 'b" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7c5cff" stop-opacity=".5"/><stop offset="1" stop-color="#7c5cff" stop-opacity="0"/></linearGradient>' +
      '<filter id="' + id + 'f" x="-5%" y="-30%" width="110%" height="160%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>';
    for (i = 0; i <= 4; i++) {
      var gv = top * i / 4, gy = y(gv);
      h += '<line x1="' + m.l + '" x2="' + (W - m.r) + '" y1="' + gy + '" y2="' + gy + '" stroke="rgba(255,255,255,.07)" stroke-dasharray="3 5"/>' +
        '<text x="' + (m.l - 8) + '" y="' + (gy + 4) + '" text-anchor="end" fill="#6d7699" font-size="10.5" font-family="ui-monospace,Menlo,monospace">' + (i ? N.bytes(gv, gv >= 1024 ? 1 : 0).replace(".0", "") : "0") + '</text>';
    }
    var every = Math.max(1, Math.ceil(n / (W < 500 ? 5 : 8)));
    for (i = 0; i < n; i += every) {
      var lbl = data.step >= 86400 ? N.date(data.ts[i]).replace(/[\u200f\u200e]/g, "") : N.clock(data.ts[i]);
      if (data.step >= 86400 && lbl.length > 8) lbl = lbl.slice(0, 8);
      h += '<text x="' + x(i) + '" y="' + (H - 8) + '" text-anchor="middle" fill="#6d7699" font-size="10.5">' + N.esc(lbl) + '</text>';
    }
    var series = [{ k: "down", c: "#22d3ee", g: "a" }, { k: "up", c: "#7c5cff", g: "b" }];
    series.forEach(function (s) {
      var pts = data[s.k].map(function (v, k) { return [x(k), y(v)]; });
      if (n > 1) {
        var line = smooth(pts);
        h += '<path d="' + line + " L" + x(n - 1) + "," + (m.t + ih) + " L" + x(0) + "," + (m.t + ih) + ' Z" fill="url(#' + id + s.g + ')"/>' +
          '<path d="' + line + '" fill="none" stroke="' + s.c + '" stroke-width="2.4" stroke-linecap="round" filter="url(#' + id + 'f)"/>';
      } else {
        h += '<circle cx="' + pts[0][0] + '" cy="' + pts[0][1] + '" r="4" fill="' + s.c + '"/>';
      }
    });
    h += '<line class="cur" x1="0" x2="0" y1="' + m.t + '" y2="' + (m.t + ih) + '" stroke="rgba(255,255,255,.35)" stroke-dasharray="4 4" opacity="0"/>' +
      '<circle class="d1" r="5" fill="#22d3ee" stroke="#0a0f1f" stroke-width="2" opacity="0"/><circle class="d2" r="5" fill="#7c5cff" stroke="#0a0f1f" stroke-width="2" opacity="0"/>';
    if (!total) h += '<text x="' + (W / 2) + '" y="' + (H / 2) + '" text-anchor="middle" fill="#6d7699" font-size="13">' + N.esc(N.t("no_traffic")) + '</text>';
    svg.innerHTML = h;
    host.appendChild(svg);
    var tip = document.createElement("div"); tip.className = "tip"; host.appendChild(tip);
    var cur = N.$(".cur", svg), d1 = N.$(".d1", svg), d2 = N.$(".d2", svg);
    function move(ev) {
      var r = svg.getBoundingClientRect(), px = (ev.clientX - r.left) * (W / r.width);
      var k = Math.round((px - m.l) / (iw / Math.max(1, n - 1)));
      k = Math.max(0, Math.min(n - 1, k));
      var cx = x(k);
      cur.setAttribute("x1", cx); cur.setAttribute("x2", cx); cur.setAttribute("opacity", 1);
      d1.setAttribute("cx", cx); d1.setAttribute("cy", y(data.down[k])); d1.setAttribute("opacity", 1);
      d2.setAttribute("cx", cx); d2.setAttribute("cy", y(data.up[k])); d2.setAttribute("opacity", 1);
      tip.innerHTML = "<b>" + N.esc(data.step >= 86400 ? N.date(data.ts[k]) : N.datetime(data.ts[k])) + "</b>" +
        '<div><i style="background:#22d3ee"></i>' + N.esc(N.t("download")) + ": <span style='margin-inline-start:auto;font-weight:700' class='ltr'>" + N.bytes(data.down[k]) + "</span></div>" +
        '<div><i style="background:#7c5cff"></i>' + N.esc(N.t("upload")) + ": <span style='margin-inline-start:auto;font-weight:700' class='ltr'>" + N.bytes(data.up[k]) + "</span></div>";
      var left = cx * (r.width / W) + 14; if (left > r.width - 150) left = cx * (r.width / W) - 160;
      tip.style.left = Math.max(0, left) + "px"; tip.style.top = "10px"; tip.style.opacity = 1;
    }
    function leave() { tip.style.opacity = 0; cur.setAttribute("opacity", 0); d1.setAttribute("opacity", 0); d2.setAttribute("opacity", 0); }
    svg.addEventListener("mousemove", move); svg.addEventListener("mouseleave", leave);
    svg.addEventListener("touchmove", function (e) { if (e.touches[0]) move(e.touches[0]); }, { passive: true });
    svg.addEventListener("touchend", leave);
  };

  N.sparkline = function (vals, color) {
    var W = 140, H = 52, n = vals.length, max = Math.max.apply(null, vals.concat([1]));
    if (n < 2) return "";
    var pts = vals.map(function (v, i) { return [i * W / (n - 1), H - 4 - (v / max) * (H - 12)]; });
    var d = smooth(pts), id = "s" + (++gid);
    return '<svg class="spark" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none"><defs><linearGradient id="' + id + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="' + color + '" stop-opacity=".35"/><stop offset="1" stop-color="' + color + '" stop-opacity="0"/></linearGradient></defs>' +
      '<path d="' + d + " L" + W + "," + H + " L0," + H + ' Z" fill="url(#' + id + ')"/><path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="2" stroke-linecap="round"/></svg>';
  };

  /* ring gauge: returns html */
  N.ring = function (pct, size, label, sub, colors) {
    size = size || 110; var sw = Math.max(8, size / 11), r = (size - sw) / 2, c = 2 * Math.PI * r;
    pct = Math.max(0, Math.min(100, pct || 0)); var id = "r" + (++gid);
    colors = colors || (pct > 90 ? ["#fb7185", "#f43f5e"] : pct > 70 ? ["#fbbf24", "#f59e0b"] : ["#7c5cff", "#22d3ee"]);
    return '<div class="ring" style="width:' + size + "px;height:" + size + 'px"><svg width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + " " + size + '" style="transform:rotate(-90deg)">' +
      '<defs><linearGradient id="' + id + '" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="' + colors[0] + '"/><stop offset="1" stop-color="' + colors[1] + '"/></linearGradient></defs>' +
      '<circle cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="' + sw + '"/>' +
      '<circle cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="url(#' + id + ')" stroke-width="' + sw + '" stroke-linecap="round" stroke-dasharray="' + c + '" stroke-dashoffset="' + (c * (1 - pct / 100)) + '" style="transition:stroke-dashoffset .8s cubic-bezier(.2,.7,.2,1);filter:drop-shadow(0 0 6px ' + colors[0] + '88)"/></svg>' +
      '<div class="c"><b class="ltr">' + label + "</b>" + (sub ? "<small>" + sub + "</small>" : "") + "</div></div>";
  };

  N.bg = function () {
    if (N.$(".bg")) return;
    var b = document.createElement("div"); b.className = "bg"; b.innerHTML = "<i></i><i></i><i></i>"; document.body.prepend(b);
  };
  document.addEventListener("DOMContentLoaded", function () { N.bg(); N.applyLang(); });
})();
