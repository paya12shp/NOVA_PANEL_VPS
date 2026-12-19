#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Nova Panel - multi-protocol VPN panel
Cores : Xray-core (VLESS / VMess / Trojan), WireGuard, OpenVPN
Stack : Flask + SQLite, served by cheroot (falls back to Flask dev server)
"""
import os
import sys
import re
import json
import time
import uuid
import base64
import secrets
import string
import sqlite3
import threading
import subprocess
import shutil
import socket
import ipaddress
import argparse
import logging
import platform
import zipfile
import io
import hashlib
import random
import urllib.request
import urllib.parse
from contextlib import contextmanager
from functools import wraps

VERSION = "1.0.0"
HOME = os.environ.get("NOVA_HOME", "/opt/nova-panel")
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HOME, "data")
RUN_DIR = os.path.join(HOME, "runtime")
CORES_DIR = os.path.join(HOME, "cores")
DB_PATH = os.path.join(DATA_DIR, "nova.db")
XRAY_BIN = os.path.join(CORES_DIR, "xray", "xray")
XRAY_CFG = os.path.join(RUN_DIR, "xray.json")
OVPN_DIR = os.path.join(RUN_DIR, "ovpn")
PKI_DIR = os.path.join(RUN_DIR, "pki")
TLS_DIR = os.path.join(RUN_DIR, "tls")
WG_IFACE = "nova-wg"
DEV = os.environ.get("NOVA_DEV") == "1"
WG_CONF = os.path.join(RUN_DIR, WG_IFACE + ".conf") if DEV else "/etc/wireguard/%s.conf" % WG_IFACE
HAS_SYSTEMD = os.path.isdir("/run/systemd/system") and not DEV
STD_PORTS = {"openvpn": {1194}, "wireguard": {51820}}
XRAY_PROTOS = ("vless", "vmess", "trojan")
COLLECT_INTERVAL = 15


# ----------------------------------------------------------------------------
# Light-weight entry used by OpenVPN's client-connect hook (must stay fast)
# ----------------------------------------------------------------------------
def _ovpn_check(cn):
    try:
        cid = int(str(cn).lstrip("c"))
        c = sqlite3.connect(DB_PATH, timeout=5)
        r = c.execute("SELECT status FROM clients WHERE id=?", (cid,)).fetchone()
        c.close()
        return 0 if (r and r[0] == "active") else 1
    except Exception:
        return 1


if __name__ == "__main__" and len(sys.argv) >= 3 and sys.argv[1] == "--ovpn-check":
    sys.exit(_ovpn_check(sys.argv[2]))

from flask import (Flask, Blueprint, request, jsonify, session, render_template,
                   Response, abort, make_response)
from werkzeug.security import generate_password_hash, check_password_hash

logging.basicConfig(level=logging.INFO, format="%(asctime)s [nova] %(levelname)s %(message)s",
                    stream=sys.stdout)
log = logging.getLogger("nova")


# ----------------------------------------------------------------------------
# Basic helpers
# ----------------------------------------------------------------------------
def now():
    return int(time.time())


def rand_str(n=12, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def sh(cmd, timeout=30, input=None, env=None):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True,
                           timeout=timeout, input=input, env=env)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError as e:
        return 127, str(e)
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except Exception as e:  # pragma: no cover
        return 1, str(e)


def have(binary):
    return shutil.which(binary) is not None


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False


def fmt_host(h):
    return "[%s]" % h if ":" in h and not h.startswith("[") else h


def q(v):
    return urllib.parse.quote(str(v), safe="")


def write_file(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_file(path, default=""):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except Exception:
        return default


class ApiError(Exception):
    def __init__(self, code, msg=None, status=400):
        super().__init__(msg or code)
        self.code = code
        self.msg = msg or code
        self.status = status


def to_int(v, default=0, lo=None, hi=None):
    try:
        n = int(float(v))
    except Exception:
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def to_float(v, default=0.0, lo=None, hi=None):
    try:
        n = float(v)
    except Exception:
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inbounds(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  protocol TEXT NOT NULL,
  network TEXT NOT NULL DEFAULT 'tcp',
  security TEXT NOT NULL DEFAULT 'none',
  port INTEGER NOT NULL,
  path TEXT DEFAULT '',
  host TEXT DEFAULT '',
  extra TEXT DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER);
CREATE TABLE IF NOT EXISTS clients(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  uuid TEXT NOT NULL,
  password TEXT NOT NULL,
  token TEXT UNIQUE NOT NULL,
  total INTEGER NOT NULL DEFAULT 0,
  up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  expire INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  dynamic INTEGER NOT NULL DEFAULT 1,
  note TEXT DEFAULT '',
  wg_priv TEXT, wg_pub TEXT, wg_ip TEXT,
  last_seen INTEGER NOT NULL DEFAULT 0,
  created INTEGER);
CREATE TABLE IF NOT EXISTS client_inbounds(
  client_id INTEGER NOT NULL, inbound_id INTEGER NOT NULL,
  PRIMARY KEY(client_id, inbound_id),
  FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE,
  FOREIGN KEY(inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS traffic(
  client_id INTEGER NOT NULL, hour INTEGER NOT NULL,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(client_id, hour));
CREATE INDEX IF NOT EXISTS idx_traffic_hour ON traffic(hour);
CREATE TABLE IF NOT EXISTS counters(key TEXT PRIMARY KEY, a INTEGER NOT NULL DEFAULT 0, b INTEGER NOT NULL DEFAULT 0);
"""


def db_connect():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


@contextmanager
def db():
    c = db_connect()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def get_setting(key, default=None):
    with db() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r and r["value"] is not None else default


def set_settings(d):
    with db() as c:
        for k, v in d.items():
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, str(v)))


# ----------------------------------------------------------------------------
# Crypto helpers (WireGuard keys without needing the wg binary)
# ----------------------------------------------------------------------------
_P = 2 ** 255 - 19


def _x25519(k, u):
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    a24 = 121665
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % _P
        AA = A * A % _P
        B = (x2 - z2) % _P
        BB = B * B % _P
        E = (AA - BB) % _P
        C = (x3 + z3) % _P
        D = (x3 - z3) % _P
        DA = D * A % _P
        CB = C * B % _P
        x3 = pow(DA + CB, 2, _P)
        z3 = x1 * pow(DA - CB, 2, _P) % _P
        x2 = AA * BB % _P
        z2 = E * (AA + a24 * E) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return x2 * pow(z2, _P - 2, _P) % _P


def wg_pubkey(priv_b64):
    k = bytearray(base64.b64decode(priv_b64))
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    pub = _x25519(int.from_bytes(bytes(k), "little"), 9)
    return base64.b64encode(pub.to_bytes(32, "little")).decode()


def wg_genkeys():
    k = bytearray(os.urandom(32))
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    priv = base64.b64encode(bytes(k)).decode()
    return priv, wg_pubkey(priv)


# ----------------------------------------------------------------------------
# System helpers
# ----------------------------------------------------------------------------
def svc(action, name, timeout=60):
    if not HAS_SYSTEMD:
        return 1, "no systemd"
    return sh(["systemctl", action, name], timeout=timeout)


def svc_active(name):
    if not HAS_SYSTEMD:
        return False
    rc, _ = sh(["systemctl", "is-active", "--quiet", name])
    return rc == 0


def listening_ports():
    rc, out = sh(["ss", "-H", "-lntu"])
    if rc != 0:
        return None
    s = set()
    for line in out.splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        proto = "tcp" if p[0].startswith("tcp") else "udp"
        m = re.search(r":(\d+)$", p[4])
        if m:
            s.add((proto, int(m.group(1))))
    return s


def default_nic():
    rc, out = sh(["ip", "-o", "route", "get", "1.1.1.1"])
    m = re.search(r"dev (\S+)", out) if rc == 0 else None
    return m.group(1) if m else "eth0"


def l4(ib):
    p, n = ib["protocol"], ib["network"]
    if p == "wireguard":
        return "udp"
    if p == "openvpn":
        return "udp" if n == "udp" else "tcp"
    return "udp" if n == "kcp" else "tcp"


_fw_done = set()


def fw_open(port, proto):
    key = (port, proto)
    if key in _fw_done or DEV or os.geteuid() != 0:
        return
    _fw_done.add(key)
    try:
        if have("ufw"):
            rc, out = sh(["ufw", "status"])
            if out.startswith("Status: active"):
                sh(["ufw", "allow", "%d/%s" % (port, proto)])
        if have("firewall-cmd"):
            rc, _ = sh(["firewall-cmd", "--state"])
            if rc == 0:
                sh(["firewall-cmd", "--permanent", "--add-port=%d/%s" % (port, proto)])
                sh(["firewall-cmd", "--reload"])
        if have("iptables"):
            rule = ["INPUT", "-p", proto, "--dport", str(port), "-j", "ACCEPT"]
            rc, _ = sh(["iptables", "-C"] + rule)
            if rc != 0:
                sh(["iptables", "-I"] + rule)
    except Exception:
        log.exception("firewall")


def ensure_nat(cidr):
    if DEV or os.geteuid() != 0 or not have("iptables"):
        return
    sh(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    nic = default_nic()
    rule = ["-s", cidr, "-o", nic, "-j", "MASQUERADE"]
    rc, _ = sh(["iptables", "-t", "nat", "-C", "POSTROUTING"] + rule)
    if rc != 0:
        sh(["iptables", "-t", "nat", "-A", "POSTROUTING"] + rule)
    for r in (["-s", cidr, "-j", "ACCEPT"], ["-d", cidr, "-j", "ACCEPT"]):
        rc, _ = sh(["iptables", "-C", "FORWARD"] + r)
        if rc != 0:
            sh(["iptables", "-I", "FORWARD"] + r)


def pick_port(proto="tcp", avoid=()):
    used = set()
    with db() as c:
        for r in c.execute("SELECT port FROM inbounds"):
            used.add(r["port"])
    lp = listening_ports() or set()
    used |= {p for _, p in lp}
    used |= set(avoid)
    used.add(to_int(get_setting("panel_port", "0")))
    banned = {1194, 51820, 8080, 8443, 3306, 5432, 6379}
    for _ in range(500):
        p = random.randint(10000, 60000)
        if p not in used and p not in banned:
            return p
    raise ApiError("no_port", "could not find a free port")


_ip_cache = {"v": None, "t": 0}


def detect_public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "nova-panel"})
            v = urllib.request.urlopen(req, timeout=5).read().decode().strip()
            ipaddress.ip_address(v)
            _ip_cache.update(v=v, t=time.time())
            return v
        except Exception:
            continue
    return None


def server_host():
    h = get_setting("server_host", "")
    if h:
        return h
    if _ip_cache["v"]:
        return _ip_cache["v"]
    try:
        h = request.host
        if h.startswith("["):
            return h[1:h.index("]")]
        return h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    except Exception:
        return "127.0.0.1"


# ----------------------------------------------------------------------------
# TLS (self-signed fallback)
# ----------------------------------------------------------------------------
def tls_files():
    crt, key = get_setting("tls_cert", ""), get_setting("tls_key", "")
    if crt and key and os.path.isfile(crt) and os.path.isfile(key):
        return crt, key, True
    host = get_setting("server_host", "") or _ip_cache["v"] or "nova.local"
    crt, key = os.path.join(TLS_DIR, "self.crt"), os.path.join(TLS_DIR, "self.key")
    stamp = os.path.join(TLS_DIR, "self.host")
    if not (os.path.exists(crt) and os.path.exists(key) and read_file(stamp) == host):
        os.makedirs(TLS_DIR, exist_ok=True)
        san = ("IP:%s" % host) if is_ip(host) else ("DNS:%s" % host)
        cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
               "-days", "3650", "-subj", "/CN=%s" % host, "-addext", "subjectAltName=%s,DNS:localhost" % san]
        rc, out = sh(cmd, timeout=60)
        if rc != 0:
            cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                   "-days", "3650", "-subj", "/CN=%s" % host]
            rc, out = sh(cmd, timeout=60)
            if rc != 0:
                raise RuntimeError("openssl failed: " + out[-200:])
        os.chmod(key, 0o600)
        write_file(stamp, host)
    return crt, key, False


# ----------------------------------------------------------------------------
# Inbound / client model helpers
# ----------------------------------------------------------------------------
def inbound_extra(ib):
    try:
        return json.loads(ib["extra"] or "{}")
    except Exception:
        return {}


def active_clients_for(inbound_id):
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT c.* FROM clients c JOIN client_inbounds ci ON ci.client_id=c.id "
            "WHERE ci.inbound_id=? AND c.status='active' ORDER BY c.id", (inbound_id,))]


def client_inbounds(cid, only_enabled=True):
    with db() as c:
        sql = ("SELECT i.* FROM inbounds i JOIN client_inbounds ci ON ci.inbound_id=i.id "
               "WHERE ci.client_id=?")
        if only_enabled:
            sql += " AND i.enabled=1"
        sql += " ORDER BY i.id"
        return [dict(r) for r in c.execute(sql, (cid,))]


def eval_status(c):
    if c["status"] == "disabled":
        return "disabled"
    if c["expire"] and c["expire"] < now():
        return "expired"
    if c["total"] and (c["up"] + c["down"]) >= c["total"]:
        return "limited"
    return "active"


def alloc_wg_ip(c):
    sub = ipaddress.ip_network(get_setting("wg_subnet", "10.66.0.0/24"))
    used = {r["wg_ip"] for r in c.execute("SELECT wg_ip FROM clients WHERE wg_ip IS NOT NULL")}
    for i, h in enumerate(sub.hosts()):
        if i == 0:
            continue  # server
        if str(h) not in used:
            return str(h)
    raise ApiError("wg_full", "WireGuard subnet is full")


def ensure_wg_client(c, cid):
    r = c.execute("SELECT wg_priv, wg_pub, wg_ip FROM clients WHERE id=?", (cid,)).fetchone()
    if r and r["wg_priv"] and r["wg_pub"] and r["wg_ip"]:
        return
    priv, pub = (r["wg_priv"], r["wg_pub"]) if (r and r["wg_priv"] and r["wg_pub"]) else wg_genkeys()
    ip = r["wg_ip"] or alloc_wg_ip(c)
    c.execute("UPDATE clients SET wg_priv=?, wg_pub=?, wg_ip=? WHERE id=?", (priv, pub, ip, cid))


# ----------------------------------------------------------------------------
# Link / client-file builders
# ----------------------------------------------------------------------------
def sni_for(ib, host):
    s = ib["host"] or get_setting("sni", "")
    if s:
        return s
    return "" if is_ip(host) else host


def build_link(c, ib, host):
    proto, net, sec, port = ib["protocol"], ib["network"], ib["security"], ib["port"]
    name = "%s-%s" % (ib["name"], c["name"])
    tls = sec == "tls"
    sni = sni_for(ib, host) if tls else ""
    hdr_host = ib["host"] or sni or host
    _, _, real = tls_files() if tls else (None, None, True)
    insecure = tls and not real
    H = fmt_host(host)
    path = ib["path"] or ""

    if proto == "vmess":
        j = {"v": "2", "ps": name, "add": host, "port": str(port), "id": c["uuid"], "aid": "0",
             "scy": "auto", "net": net, "type": "none", "host": "", "path": "", "tls": "tls" if tls else "",
             "sni": sni, "alpn": "", "fp": "chrome" if tls else ""}
        if net == "ws":
            j["host"], j["path"] = hdr_host, path or "/"
        elif net == "grpc":
            j["path"], j["type"] = path, "gun"
        elif net == "kcp":
            j["path"] = path
        elif net == "tcp":
            j["type"] = "none"
        if insecure:
            j["allowInsecure"] = True
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode()).decode()

    params = [("type", net), ("security", sec)]
    if proto == "vless":
        params.insert(0, ("encryption", "none"))
    if net == "tcp":
        params.append(("headerType", "none"))
    elif net == "ws":
        params += [("path", path or "/"), ("host", hdr_host)]
    elif net == "grpc":
        params += [("serviceName", path), ("mode", "gun")]
    elif net == "kcp":
        params += [("headerType", "none"), ("seed", path)]
    if tls:
        if sni:
            params.append(("sni", sni))
        params += [("fp", "chrome"), ("alpn", "h2,http/1.1" if net != "ws" else "http/1.1")]
        if net == "grpc":
            params[-1] = ("alpn", "h2")
        if insecure:
            params += [("allowInsecure", "1"), ("insecure", "1")]
    qs = "&".join("%s=%s" % (k, q(v)) for k, v in params)
    if proto == "vless":
        return "vless://%s@%s:%d?%s#%s" % (c["uuid"], H, port, qs, q(name))
    return "trojan://%s@%s:%d?%s#%s" % (q(c["password"]), H, port, qs, q(name))


def wg_client_conf(c, ib, host):
    srv_pub = get_setting("wg_pub", "")
    dns = ", ".join(x for x in (get_setting("dns1", "1.1.1.1"), get_setting("dns2", "8.8.8.8")) if x)
    return ("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = 1280\n\n"
            "[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = 25\n") % (c["wg_priv"], c["wg_ip"], dns, srv_pub, fmt_host(host), ib["port"])


def wg_uri(c, ib, host):
    srv_pub = get_setting("wg_pub", "")
    return "wireguard://%s@%s:%d?address=%s&publickey=%s&mtu=1280#%s" % (
        q(c["wg_priv"]), fmt_host(host), ib["port"], q(c["wg_ip"] + "/32"), q(srv_pub),
        q("%s-%s" % (ib["name"], c["name"])))


def ovpn_client_file(c, ib, host):
    ensure_pki()
    ensure_client_cert(c["id"])
    ex = inbound_extra(ib)
    proto = "udp" if ib["network"] == "udp" else "tcp-client"
    ca = read_file(os.path.join(PKI_DIR, "ca.crt")).strip()
    crt = read_file(os.path.join(PKI_DIR, "clients", "c%d.crt" % c["id"])).strip()
    key = read_file(os.path.join(PKI_DIR, "clients", "c%d.key" % c["id"])).strip()
    ta = read_file(os.path.join(PKI_DIR, "ta.key")).strip()
    return ("client\ndev tun\nproto %s\nremote %s %d\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n"
            "remote-cert-tls server\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"
            "auth-nocache\ntls-version-min 1.2\nverb 3\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n"
            "<tls-crypt>\n%s\n</tls-crypt>\n") % (proto, host, ib["port"], ca, crt, key, ta)


def client_configs(c, host):
    """All configs of a client: list of dicts (link / qr text / file info)."""
    out = []
    ibs = client_inbounds(c["id"])
    listening = listening_ports()
    for ib in ibs:
        proto = ib["protocol"]
        item = {"inbound_id": ib["id"], "name": "%s-%s" % (ib["name"], c["name"]), "inbound": ib["name"],
                "protocol": proto, "network": ib["network"], "security": ib["security"], "port": ib["port"],
                "link": None, "qr": None, "file": None, "file_ext": None,
                "up": True if listening is None else ((l4(ib), ib["port"]) in listening)}
        if proto in XRAY_PROTOS:
            item["link"] = item["qr"] = build_link(c, ib, host)
        elif proto == "wireguard":
            with db() as cx:
                ensure_wg_client(cx, c["id"])
                r = dict(cx.execute("SELECT * FROM clients WHERE id=?", (c["id"],)).fetchone())
            item["link"] = wg_uri(r, ib, host)
            item["qr"] = wg_client_conf(r, ib, host)
            item["file"], item["file_ext"] = True, "conf"
        elif proto == "openvpn":
            item["file"], item["file_ext"] = True, "ovpn"
        out.append(item)
    return out


def client_file(c, inbound_id, host):
    ibs = {i["id"]: i for i in client_inbounds(c["id"])}
    ib = ibs.get(inbound_id)
    if not ib:
        raise ApiError("not_found", "config not found", 404)
    if ib["protocol"] == "wireguard":
        with db() as cx:
            ensure_wg_client(cx, c["id"])
            r = dict(cx.execute("SELECT * FROM clients WHERE id=?", (c["id"],)).fetchone())
        return wg_client_conf(r, ib, host), "%s-%s.conf" % (safe_fn(ib["name"]), safe_fn(c["name"]))
    if ib["protocol"] == "openvpn":
        return ovpn_client_file(c, ib, host), "%s-%s.ovpn" % (safe_fn(ib["name"]), safe_fn(c["name"]))
    raise ApiError("not_found", "no file for this protocol", 404)


def safe_fn(s):
    return re.sub(r"[^\w\-.]+", "_", s, flags=re.UNICODE).strip("_") or "nova"


# ----------------------------------------------------------------------------
# OpenVPN PKI
# ----------------------------------------------------------------------------
_pki_lock = threading.Lock()


def _ossl(args):
    rc, out = sh(["openssl"] + args, timeout=60)
    if rc != 0:
        raise RuntimeError("openssl %s failed: %s" % (args[0], out[-300:]))


def _sign(name, cn, ext, directory=None):
    d = directory or PKI_DIR
    os.makedirs(d, mode=0o700, exist_ok=True)
    key, csr, crt = (os.path.join(d, name + s) for s in (".key", ".csr", ".crt"))
    _ossl(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-keyout", key, "-out", csr, "-subj", "/CN=%s" % cn])
    extf = os.path.join(d, name + ".ext")
    write_file(extf, ext)
    _ossl(["x509", "-req", "-in", csr, "-CA", os.path.join(PKI_DIR, "ca.crt"), "-CAkey",
           os.path.join(PKI_DIR, "ca.key"), "-CAcreateserial", "-out", crt, "-days", "3650", "-extfile", extf])
    os.chmod(key, 0o600)
    for f in (csr, extf):
        try:
            os.remove(f)
        except OSError:
            pass


def ensure_pki():
    with _pki_lock:
        os.makedirs(PKI_DIR, mode=0o700, exist_ok=True)
        ca = os.path.join(PKI_DIR, "ca.crt")
        if not os.path.exists(ca):
            _ossl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                   "-keyout", os.path.join(PKI_DIR, "ca.key"), "-out", ca, "-days", "3650",
                   "-subj", "/CN=Nova-VPN-CA"])
            os.chmod(os.path.join(PKI_DIR, "ca.key"), 0o600)
        if not os.path.exists(os.path.join(PKI_DIR, "server.crt")):
            _sign("server", "nova-server",
                  "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyAgreement\nextendedKeyUsage=serverAuth\n")
        ta = os.path.join(PKI_DIR, "ta.key")
        if not os.path.exists(ta):
            raw = secrets.token_hex(256)
            lines = [raw[i:i + 32] for i in range(0, 512, 32)]
            write_file(ta, "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(lines) +
                       "\n-----END OpenVPN Static key V1-----\n")


def ensure_client_cert(cid):
    with _pki_lock:
        d = os.path.join(PKI_DIR, "clients")
        if not os.path.exists(os.path.join(d, "c%d.crt" % cid)):
            _sign("c%d" % cid, "c%d" % cid,
                  "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n", d)


# ----------------------------------------------------------------------------
# Config generation + apply
# ----------------------------------------------------------------------------
APPLY_LOCK = threading.RLock()


def xray_inbound(ib, clients):
    proto, net, sec = ib["protocol"], ib["network"], ib["security"]
    cl = []
    for c in clients:
        email = "c%d" % c["id"]
        if proto == "trojan":
            cl.append({"password": c["password"], "email": email, "level": 0})
        else:
            cl.append({"id": c["uuid"], "email": email, "level": 0})
    settings = {"clients": cl}
    if proto == "vless":
        settings["decryption"] = "none"
    ss = {"network": net, "security": sec}
    if net == "ws":
        ws = {"path": ib["path"] or "/"}
        if ib["host"]:
            ws["headers"] = {"Host": ib["host"]}
        ss["wsSettings"] = ws
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": ib["path"]}
    elif net == "kcp":
        ss["kcpSettings"] = {"mtu": 1350, "tti": 20, "uplinkCapacity": 50, "downlinkCapacity": 100,
                             "congestion": False, "readBufferSize": 2, "writeBufferSize": 2,
                             "header": {"type": "none"}, "seed": ib["path"]}
    if sec == "tls":
        crt, key, _ = tls_files()
        alpn = {"ws": ["http/1.1"], "grpc": ["h2"]}.get(net, ["h2", "http/1.1"])
        ss["tlsSettings"] = {"alpn": alpn, "minVersion": "1.2",
                             "certificates": [{"certificateFile": crt, "keyFile": key}]}
    return {"tag": "in-%d" % ib["id"], "listen": "0.0.0.0", "port": ib["port"], "protocol": proto,
            "settings": settings, "streamSettings": ss}


PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                "::1/128", "fc00::/7", "fe80::/10"]


def build_xray_cfg(inbounds):
    api_port = to_int(get_setting("xray_api_port", "10085"), 10085)
    return {
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["StatsService"]},
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
                   "system": {"statsInboundUplink": True, "statsInboundDownlink": True}},
        "inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": api_port, "protocol": "dokodemo-door",
                      "settings": {"address": "127.0.0.1"}}] + inbounds,
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
            {"type": "field", "ip": PRIVATE_NETS, "outboundTag": "blocked"}]},
    }


UNIT_XRAY = """[Unit]
Description=Nova Panel - Xray core
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s run -c %s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
"""

UNIT_OVPN = """[Unit]
Description=Nova Panel - OpenVPN instance %%i
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s --config %s/%%i.conf
Restart=always
RestartSec=3
LimitNPROC=infinity

[Install]
WantedBy=multi-user.target
"""


def ensure_units():
    if not HAS_SYSTEMD or os.geteuid() != 0:
        return
    ovpn = shutil.which("openvpn") or "/usr/sbin/openvpn"
    units = {"nova-xray.service": UNIT_XRAY % (XRAY_BIN, XRAY_CFG),
             "nova-ovpn@.service": UNIT_OVPN % (ovpn, OVPN_DIR)}
    changed = False
    for n, t in units.items():
        p = "/etc/systemd/system/" + n
        if read_file(p) != t:
            write_file(p, t, 0o644)
            changed = True
    if changed:
        sh(["systemctl", "daemon-reload"])


def apply_xray():
    with db() as c:
        ibs = [dict(r) for r in c.execute(
            "SELECT * FROM inbounds WHERE enabled=1 AND protocol IN ('vless','vmess','trojan') ORDER BY id")]
    inbounds = []
    for ib in ibs:
        cl = active_clients_for(ib["id"])
        if cl:
            inbounds.append(xray_inbound(ib, cl))
    if not os.path.exists(XRAY_BIN):
        return ["Xray core is not installed yet"] if ibs else []
    if not inbounds:
        if svc_active("nova-xray"):
            collect_once()
            svc("disable", "nova-xray")
            svc("stop", "nova-xray")
        write_file(os.path.join(RUN_DIR, ".xray.hash"), "")
        return []
    text = json.dumps(build_xray_cfg(inbounds), indent=2)
    h = hashlib.sha256(text.encode()).hexdigest()
    hf = os.path.join(RUN_DIR, ".xray.hash")
    if read_file(hf) == h and (svc_active("nova-xray") or not HAS_SYSTEMD):
        return []
    tmp = XRAY_CFG[:-5] + ".new.json"
    write_file(tmp, text)
    rc, out = sh([XRAY_BIN, "run", "-test", "-c", tmp], timeout=30)
    if rc != 0:
        os.remove(tmp)
        return ["Xray config test failed: " + out.strip()[-400:]]
    if svc_active("nova-xray"):
        collect_once()
    os.replace(tmp, XRAY_CFG)
    write_file(hf, h)
    ensure_units()
    svc("enable", "nova-xray")
    rc, out = svc("restart", "nova-xray")
    if rc != 0 and HAS_SYSTEMD:
        return ["could not start Xray: " + out.strip()[-300:]]
    return []


def build_wg_conf(ib, peers):
    sub = ipaddress.ip_network(get_setting("wg_subnet", "10.66.0.0/24"))
    srv = "%s/%d" % (next(sub.hosts()), sub.prefixlen)
    lines = ["[Interface]", "Address = " + srv, "ListenPort = %d" % ib["port"],
             "PrivateKey = " + get_setting("wg_priv", ""), ""]
    for p in peers:
        lines += ["[Peer]", "PublicKey = " + p["wg_pub"], "AllowedIPs = %s/32" % p["wg_ip"], ""]
    return "\n".join(lines)


def wg_iface_up():
    rc, _ = sh(["ip", "link", "show", WG_IFACE])
    return rc == 0


def apply_wg():
    with db() as c:
        ib = c.execute("SELECT * FROM inbounds WHERE enabled=1 AND protocol='wireguard' ORDER BY id LIMIT 1").fetchone()
    unit = "wg-quick@" + WG_IFACE
    if not ib:
        if HAS_SYSTEMD and wg_iface_up():
            collect_once()
            svc("disable", unit)
            svc("stop", unit)
        return []
    ib = dict(ib)
    if not have("wg") or not have("wg-quick"):
        return ["WireGuard tools are not installed yet"]
    peers = []
    with db() as c:
        for cl in active_clients_for(ib["id"]):
            ensure_wg_client(c, cl["id"])
        for r in c.execute("SELECT c.* FROM clients c JOIN client_inbounds ci ON ci.client_id=c.id "
                           "WHERE ci.inbound_id=? AND c.status='active' AND c.wg_pub IS NOT NULL", (ib["id"],)):
            peers.append(dict(r))
    write_file(WG_CONF, build_wg_conf(ib, peers))
    ensure_nat(get_setting("wg_subnet", "10.66.0.0/24"))
    if DEV:
        return []
    if not wg_iface_up():
        sh(["modprobe", "wireguard"])
        svc("enable", unit)
        rc, out = svc("restart", unit)
        if rc != 0:
            rc, out = sh(["wg-quick", "up", WG_IFACE], timeout=30)
            if rc != 0:
                return ["could not start WireGuard: " + out.strip()[-300:]]
        return []
    rc, out = sh(["wg", "show", WG_IFACE, "listen-port"])
    if out.strip() != str(ib["port"]):
        collect_once()
        rc, out = svc("restart", unit)
        if rc != 0:
            sh(["wg-quick", "down", WG_IFACE])
            rc, out = sh(["wg-quick", "up", WG_IFACE])
            if rc != 0:
                return ["could not restart WireGuard: " + out.strip()[-300:]]
        return []
    rc, out = sh(["bash", "-c", "wg syncconf %s <(wg-quick strip %s)" % (WG_IFACE, WG_IFACE)])
    if rc != 0:
        return ["wg syncconf failed: " + out.strip()[-300:]]
    return []


def build_ovpn_conf(ib):
    ex = inbound_extra(ib)
    proto = "udp" if ib["network"] == "udp" else "tcp"
    dns = [x for x in (get_setting("dns1", "1.1.1.1"), get_setting("dns2", "8.8.8.8")) if x]
    lines = [
        "port %d" % ib["port"], "proto " + proto, "dev tun", "dev-type tun",
        "ca %s" % os.path.join(PKI_DIR, "ca.crt"),
        "cert %s" % os.path.join(PKI_DIR, "server.crt"),
        "key %s" % os.path.join(PKI_DIR, "server.key"),
        "dh none", "topology subnet",
        "server %s 255.255.255.0" % ex.get("subnet", "10.77.1.0"),
        'push "redirect-gateway def1 bypass-dhcp"',
    ] + ['push "dhcp-option DNS %s"' % d for d in dns] + [
        "keepalive 10 60", "duplicate-cn", "max-clients 250",
        "cipher AES-256-GCM", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        "tls-crypt %s" % os.path.join(PKI_DIR, "ta.key"), "tls-version-min 1.2",
        "persist-key", "persist-tun", "verb 1", "script-security 2",
        "client-connect %s" % os.path.join(OVPN_DIR, "connect.sh"),
        "management 127.0.0.1 %d" % ex.get("mgmt", 17001),
    ]
    if proto == "udp":
        lines.append("explicit-exit-notify 1")
    return "\n".join(lines) + "\n"


def list_ovpn_units():
    if not HAS_SYSTEMD:
        return set()
    rc, out = sh(["systemctl", "list-units", "nova-ovpn@*", "--all", "--plain", "--no-legend"])
    ids = set()
    for line in out.splitlines():
        m = re.match(r"\s*nova-ovpn@(\d+)\.service", line)
        if m:
            ids.add(int(m.group(1)))
    return ids


def apply_ovpn():
    with db() as c:
        ibs = [dict(r) for r in c.execute("SELECT * FROM inbounds WHERE enabled=1 AND protocol='openvpn' ORDER BY id")]
    warns = []
    if ibs and not have("openvpn"):
        return ["OpenVPN is not installed yet"]
    desired = set()
    if ibs:
        ensure_pki()
        os.makedirs(OVPN_DIR, exist_ok=True)
        write_file(os.path.join(OVPN_DIR, "connect.sh"),
                   '#!/bin/sh\nNOVA_HOME="%s" exec "%s" "%s" --ovpn-check "$common_name"\n' % (
                       HOME, sys.executable, os.path.join(APP_DIR, "nova.py")), 0o755)
        if not DEV:
            sh(["modprobe", "tun"])
            ensure_units()
    for ib in ibs:
        text = build_ovpn_conf(ib)
        cf = os.path.join(OVPN_DIR, "%d.conf" % ib["id"])
        changed = read_file(cf) != text
        if changed:
            write_file(cf, text)
        desired.add(ib["id"])
        ensure_nat(inbound_extra(ib).get("subnet", "10.77.1.0") + "/24")
        unit = "nova-ovpn@%d" % ib["id"]
        if HAS_SYSTEMD:
            if changed and svc_active(unit):
                collect_once()
                svc("restart", unit)
            elif not svc_active(unit):
                svc("enable", unit)
                rc, out = svc("restart", unit)
                if rc != 0:
                    warns.append("could not start OpenVPN #%d: %s" % (ib["id"], out.strip()[-200:]))
    for i in list_ovpn_units() - desired:
        svc("disable", "nova-ovpn@%d" % i)
        svc("stop", "nova-ovpn@%d" % i)
        try:
            os.remove(os.path.join(OVPN_DIR, "%d.conf" % i))
        except OSError:
            pass
    # kick sessions of clients that are no longer active
    kick_inactive_ovpn(ibs)
    return warns


def apply_firewall():
    with db() as c:
        for r in c.execute("SELECT * FROM inbounds WHERE enabled=1"):
            fw_open(r["port"], l4(dict(r)))


def apply_all():
    warnings = []
    with APPLY_LOCK:
        for fn in (apply_xray, apply_wg, apply_ovpn, apply_firewall):
            try:
                warnings += fn() or []
            except Exception as e:
                log.exception("apply step %s failed", fn.__name__)
                warnings.append("%s: %s" % (fn.__name__, e))
    return warnings


# ----------------------------------------------------------------------------
# Traffic collection
# ----------------------------------------------------------------------------
_collect_lock = threading.Lock()
_ovpn_mgmt_ports = {}


def ovpn_cmd(port, cmd):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.settimeout(3)
        s.sendall(cmd.encode() + b"\n")
        data = b""
        end = time.time() + 5
        while time.time() < end:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if re.search(rb"(^|\r?\n)(END|SUCCESS:[^\r\n]*|ERROR:[^\r\n]*)\r?\n", data):
                break
        try:
            s.sendall(b"quit\n")
        except OSError:
            pass
    return data.decode(errors="ignore")


def ovpn_ports():
    with db() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM inbounds WHERE enabled=1 AND protocol='openvpn'")]
    return [inbound_extra(r).get("mgmt", 17001) for r in rows]


def kick_inactive_ovpn(ibs):
    with db() as c:
        bad = [r["id"] for r in c.execute("SELECT id FROM clients WHERE status!='active'")]
    if not bad:
        return
    for ib in ibs:
        port = inbound_extra(ib).get("mgmt")
        if not port:
            continue
        for cid in bad:
            try:
                ovpn_cmd(port, "kill c%d" % cid)
            except Exception:
                break


def _delta(c, key, a, b):
    r = c.execute("SELECT a,b FROM counters WHERE key=?", (key,)).fetchone()
    pa, pb = (r["a"], r["b"]) if r else (0, 0)
    da = a - pa if a >= pa else a
    db_ = b - pb if b >= pb else b
    c.execute("INSERT INTO counters(key,a,b) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET a=excluded.a,b=excluded.b",
              (key, a, b))
    return da, db_


def collect_xray(c, deltas, online):
    if not os.path.exists(XRAY_BIN) or not svc_active("nova-xray"):
        return
    port = get_setting("xray_api_port", "10085")
    rc, out = sh([XRAY_BIN, "api", "statsquery", "--server=127.0.0.1:%s" % port, "-pattern", "user>>>", "-reset"],
                 timeout=12)
    if rc != 0:
        return
    try:
        stats = json.loads(out).get("stat", []) or []
    except Exception:
        return
    for s in stats:
        m = re.match(r"user>>>c(\d+)>>>traffic>>>(uplink|downlink)$", s.get("name", ""))
        if not m:
            continue
        val = to_int(s.get("value", 0))
        if val <= 0:
            continue
        cid = int(m.group(1))
        d = deltas.setdefault(cid, [0, 0])
        d[0 if m.group(2) == "uplink" else 1] += val
        online.add(cid)


def collect_wg(c, deltas, online):
    if not have("wg") or not wg_iface_up():
        return
    rc, out = sh(["wg", "show", WG_IFACE, "dump"])
    if rc != 0:
        return
    keymap = {r["wg_pub"]: r["id"] for r in c.execute("SELECT id, wg_pub FROM clients WHERE wg_pub IS NOT NULL")}
    for line in out.splitlines()[1:]:
        f = line.split("\t")
        if len(f) < 8 or f[0] not in keymap:
            continue
        cid = keymap[f[0]]
        hs, rx, tx = to_int(f[4]), to_int(f[5]), to_int(f[6])
        da, db_ = _delta(c, "wg:" + f[0], rx, tx)
        d = deltas.setdefault(cid, [0, 0])
        d[0] += da
        d[1] += db_
        if hs and now() - hs < 180:
            online.add(cid)


def collect_ovpn(c, deltas, online):
    seen = set()
    for port in ovpn_ports():
        try:
            out = ovpn_cmd(port, "status 2")
        except Exception:
            continue
        for line in out.splitlines():
            if not line.startswith("CLIENT_LIST,"):
                continue
            f = line.strip().split(",")
            if len(f) < 9:
                continue
            m = re.match(r"c(\d+)$", f[1])
            if not m:
                continue
            cid = int(m.group(1))
            key = "ovpn:%d:%s:%s" % (cid, f[8], f[2])
            seen.add(key)
            da, db_ = _delta(c, key, to_int(f[5]), to_int(f[6]))
            d = deltas.setdefault(cid, [0, 0])
            d[0] += da
            d[1] += db_
            online.add(cid)
    if seen:
        like = c.execute("SELECT key FROM counters WHERE key LIKE 'ovpn:%'").fetchall()
        for r in like:
            if r["key"] not in seen:
                c.execute("DELETE FROM counters WHERE key=?", (r["key"],))
    else:
        c.execute("DELETE FROM counters WHERE key LIKE 'ovpn:%'")


def collect_once():
    """Pull counters from all cores, write them to the database, enforce limits.
    Returns True when at least one client changed state."""
    if not _collect_lock.acquire(timeout=20):
        return False
    changed = False
    try:
        deltas, online = {}, set()
        with db() as c:
            for fn in (collect_xray, collect_wg, collect_ovpn):
                try:
                    fn(c, deltas, online)
                except Exception:
                    log.exception("collector %s", fn.__name__)
            ts = now()
            hour = ts // 3600 * 3600
            for cid, (u, d) in deltas.items():
                if u or d:
                    c.execute("UPDATE clients SET up=up+?, down=down+? WHERE id=?", (u, d, cid))
                    c.execute("INSERT INTO traffic(client_id,hour,up,down) VALUES(?,?,?,?) "
                              "ON CONFLICT(client_id,hour) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                              (cid, hour, u, d))
            for cid in online:
                c.execute("UPDATE clients SET last_seen=? WHERE id=?", (ts, cid))
            for r in c.execute("SELECT * FROM clients WHERE status!='disabled'").fetchall():
                new = eval_status(dict(r))
                if new != r["status"]:
                    c.execute("UPDATE clients SET status=? WHERE id=?", (new, r["id"]))
                    changed = True
    finally:
        _collect_lock.release()
    return changed


def prune_traffic():
    with db() as c:
        c.execute("DELETE FROM traffic WHERE hour < ?", (now() - 95 * 86400,))


def collector_loop():
    last_prune = 0
    while True:
        try:
            if collect_once():
                apply_all()
            if time.time() - last_prune > 86400:
                prune_traffic()
                last_prune = time.time()
        except Exception:
            log.exception("collector loop")
        time.sleep(COLLECT_INTERVAL)


# ----------------------------------------------------------------------------
# Cores management (download / install)
# ----------------------------------------------------------------------------
JOBS = {}
_jobs_lock = threading.Lock()


def job_log(name, msg):
    with _jobs_lock:
        j = JOBS.setdefault(name, {"state": "idle", "log": []})
        j["log"] = (j["log"] + [msg])[-40:]


def job_set(name, state):
    with _jobs_lock:
        JOBS.setdefault(name, {"state": "idle", "log": []})["state"] = state


def gh_url(url):
    p = get_setting("gh_proxy", "") or os.environ.get("GH_PROXY", "")
    return (p.rstrip("/") + "/" + url) if p else url


def xray_asset_name():
    mp = {"x86_64": "64", "amd64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a", "armv7l": "arm32-v7a",
          "armv6l": "arm32-v6", "i386": "32", "i686": "32", "s390x": "s390x", "riscv64": "riscv64"}
    return "Xray-linux-%s.zip" % mp.get(platform.machine().lower(), "64")


def install_xray():
    name = xray_asset_name()
    urls = []
    try:
        req = urllib.request.Request(gh_url("https://api.github.com/repos/XTLS/Xray-core/releases/latest"),
                                     headers={"User-Agent": "nova-panel"})
        j = json.load(urllib.request.urlopen(req, timeout=20))
        for a in j.get("assets", []):
            if a.get("name") == name:
                urls.append(a["browser_download_url"])
        job_log("xray", "latest release: %s" % j.get("tag_name"))
    except Exception as e:
        job_log("xray", "release lookup failed (%s), using direct link" % e)
    urls.append("https://github.com/XTLS/Xray-core/releases/latest/download/" + name)
    data = None
    for u in urls:
        try:
            job_log("xray", "downloading " + u)
            req = urllib.request.Request(gh_url(u), headers={"User-Agent": "nova-panel"})
            data = urllib.request.urlopen(req, timeout=90).read()
            zipfile.ZipFile(io.BytesIO(data)).testzip()
            break
        except Exception as e:
            job_log("xray", "failed: %s" % e)
            data = None
    if not data:
        raise RuntimeError("could not download Xray-core")
    zf = zipfile.ZipFile(io.BytesIO(data))
    d = os.path.dirname(XRAY_BIN)
    os.makedirs(d, exist_ok=True)
    for n in zf.namelist():
        if n in ("xray", "geoip.dat", "geosite.dat"):
            tmp = os.path.join(d, n + ".new")
            with open(tmp, "wb") as f:
                f.write(zf.read(n))
            os.chmod(tmp, 0o755 if n == "xray" else 0o644)
            os.replace(tmp, os.path.join(d, n))
    rc, out = sh([XRAY_BIN, "version"])
    if rc != 0:
        raise RuntimeError("xray binary does not run: " + out[-200:])
    job_log("xray", out.splitlines()[0] if out else "installed")


def pkg_install(pkgs):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if have("apt-get"):
        sh(["apt-get", "update", "-y", "-qq"], timeout=300, env=env)
        return sh(["apt-get", "install", "-y", "-qq"] + pkgs, timeout=900, env=env)
    if have("dnf"):
        return sh(["dnf", "install", "-y"] + pkgs, timeout=900)
    if have("yum"):
        sh(["yum", "install", "-y", "epel-release"], timeout=600)
        return sh(["yum", "install", "-y"] + pkgs, timeout=900)
    if have("apk"):
        return sh(["apk", "add"] + pkgs, timeout=600)
    if have("pacman"):
        return sh(["pacman", "-Sy", "--noconfirm"] + pkgs, timeout=900)
    return 1, "no supported package manager"


def install_core(name):
    if name == "xray":
        install_xray()
    elif name == "wireguard":
        rc, out = pkg_install(["wireguard-tools"])
        job_log(name, out.strip()[-300:])
        if rc != 0:
            raise RuntimeError("package install failed")
        sh(["modprobe", "wireguard"])
    elif name == "openvpn":
        rc, out = pkg_install(["openvpn"])
        job_log(name, out.strip()[-300:])
        if rc != 0:
            raise RuntimeError("package install failed")
        sh(["modprobe", "tun"])
    else:
        raise ApiError("not_found", "unknown core", 404)


def run_job(name, action):
    def work():
        job_set(name, "running")
        try:
            if action in ("install", "update"):
                job_log(name, "starting %s" % action)
                install_core(name)
            job_log(name, "applying configuration")
            w = apply_all()
            if action == "restart":
                restart_core(name)
            elif action == "stop":
                stop_core(name)
            for x in w:
                job_log(name, "warning: " + x)
            job_log(name, "done")
            job_set(name, "done")
        except Exception as e:
            log.exception("job %s", name)
            job_log(name, "error: %s" % e)
            job_set(name, "error")
    with _jobs_lock:
        if JOBS.get(name, {}).get("state") == "running":
            raise ApiError("busy", "this core is already being processed")
        JOBS[name] = {"state": "running", "log": []}
    threading.Thread(target=work, daemon=True).start()


def restart_core(name):
    if name == "xray":
        h = os.path.join(RUN_DIR, ".xray.hash")
        write_file(h, "")
        apply_xray()
        svc("restart", "nova-xray")
    elif name == "wireguard":
        svc("restart", "wg-quick@" + WG_IFACE)
    elif name == "openvpn":
        for i in list_ovpn_units():
            svc("restart", "nova-ovpn@%d" % i)


def stop_core(name):
    if name == "xray":
        svc("stop", "nova-xray")
    elif name == "wireguard":
        svc("stop", "wg-quick@" + WG_IFACE)
    elif name == "openvpn":
        for i in list_ovpn_units():
            svc("stop", "nova-ovpn@%d" % i)


def core_status():
    out = {}
    # xray
    ver = ""
    if os.path.exists(XRAY_BIN):
        rc, o = sh([XRAY_BIN, "version"])
        m = re.search(r"Xray (\S+)", o)
        ver = m.group(1) if m else ""
    out["xray"] = {"installed": os.path.exists(XRAY_BIN), "version": ver, "running": svc_active("nova-xray")}
    # wireguard
    ver = ""
    if have("wg"):
        rc, o = sh(["wg", "--version"])
        m = re.search(r"v([\d.]+)", o)
        ver = m.group(1) if m else ""
    out["wireguard"] = {"installed": have("wg") and have("wg-quick"), "version": ver,
                        "running": wg_iface_up() if have("ip") else False,
                        "kernel": os.path.exists("/sys/module/wireguard") or os.path.exists("/sys/module/wireguard/")}
    # openvpn
    ver = ""
    if have("openvpn"):
        rc, o = sh(["openvpn", "--version"])
        m = re.search(r"OpenVPN ([\d.]+)", o)
        ver = m.group(1) if m else ""
    out["openvpn"] = {"installed": have("openvpn"), "version": ver, "running": bool(
        [i for i in list_ovpn_units() if svc_active("nova-ovpn@%d" % i)]),
        "tun": os.path.exists("/dev/net/tun")}
    for k in out:
        with _jobs_lock:
            j = JOBS.get(k, {"state": "idle", "log": []})
            out[k]["job"] = {"state": j["state"], "log": list(j["log"])[-12:]}
    return out


def ensure_cores_background():
    if DEV or os.geteuid() != 0 or get_setting("auto_cores", "1") != "1":
        return

    def work():
        time.sleep(3)
        for name, ok in (("xray", os.path.exists(XRAY_BIN)), ("wireguard", have("wg")), ("openvpn", have("openvpn"))):
            if not ok:
                try:
                    run_job(name, "install")
                    while JOBS.get(name, {}).get("state") == "running":
                        time.sleep(2)
                except Exception:
                    log.exception("auto core %s", name)
    threading.Thread(target=work, daemon=True).start()


# ----------------------------------------------------------------------------
# System stats (/proc based, no external deps)
# ----------------------------------------------------------------------------
_sys_state = {"cpu": None, "net": None, "cpu_pct": 0.0, "rx": 0.0, "tx": 0.0, "t": 0}


def _read_cpu():
    try:
        v = [int(x) for x in read_file("/proc/stat").splitlines()[0].split()[1:]]
        return sum(v), v[3] + (v[4] if len(v) > 4 else 0)
    except Exception:
        return None


def _read_net():
    rx = tx = 0
    try:
        for line in read_file("/proc/net/dev").splitlines()[2:]:
            name, data = line.split(":", 1)
            if name.strip() == "lo":
                continue
            f = data.split()
            rx += int(f[0])
            tx += int(f[8])
    except Exception:
        pass
    return rx, tx


def sys_stats():
    st = _sys_state
    t = time.time()
    if t - st["t"] >= 1.0:
        cpu, net = _read_cpu(), _read_net()
        if st["cpu"] and cpu:
            dt, di = cpu[0] - st["cpu"][0], cpu[1] - st["cpu"][1]
            st["cpu_pct"] = round(100.0 * (dt - di) / dt, 1) if dt > 0 else 0.0
        if st["net"] and st["t"]:
            el = t - st["t"]
            st["rx"] = max(0.0, (net[0] - st["net"][0]) / el)
            st["tx"] = max(0.0, (net[1] - st["net"][1]) / el)
        st["cpu"], st["net"], st["t"] = cpu, net, t
    mem = {}
    for line in read_file("/proc/meminfo").splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            mem[k] = int(v.split()[0]) * 1024
    total = mem.get("MemTotal", 0)
    avail = mem.get("MemAvailable", 0)
    try:
        du = shutil.disk_usage("/")
        disk = {"total": du.total, "used": du.used}
    except Exception:
        disk = {"total": 0, "used": 0}
    try:
        up = int(float(read_file("/proc/uptime", "0").split()[0]))
    except Exception:
        up = 0
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except Exception:
        load = [0, 0, 0]
    return {"cpu": st["cpu_pct"], "mem": {"total": total, "used": max(0, total - avail)}, "disk": disk,
            "uptime": up, "load": load, "rx_speed": st["rx"], "tx_speed": st["tx"],
            "cores": os.cpu_count() or 1}


# ----------------------------------------------------------------------------
# Traffic series
# ----------------------------------------------------------------------------
def traffic_series(client_id, rng):
    n, per = {"24h": (24, 1), "7d": (7, 24), "30d": (30, 24)}.get(rng, (24, 1))
    end = now() // 3600 * 3600
    start = end - (n * per - 1) * 3600
    up = [0] * (n * per)
    down = [0] * (n * per)
    with db() as c:
        if client_id:
            rows = c.execute("SELECT hour, SUM(up) u, SUM(down) d FROM traffic WHERE client_id=? AND hour>=? "
                             "GROUP BY hour", (client_id, start))
        else:
            rows = c.execute("SELECT hour, SUM(up) u, SUM(down) d FROM traffic WHERE hour>=? GROUP BY hour", (start,))
        for r in rows:
            i = (r["hour"] - start) // 3600
            if 0 <= i < len(up):
                up[i] += r["u"]
                down[i] += r["d"]
    labels, ups, downs = [], [], []
    for b in range(n):
        s, e = b * per, (b + 1) * per
        labels.append(start + s * 3600)
        ups.append(sum(up[s:e]))
        downs.append(sum(down[s:e]))
    return {"range": rng, "step": per * 3600, "ts": labels, "up": ups, "down": downs}


# ----------------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------------
HOST_RE = re.compile(r"^[A-Za-z0-9.\-_]{0,253}$")


def clean_name(v, default="user"):
    s = re.sub(r"\s+", " ", str(v or "")).strip()
    s = re.sub(r"[\x00-\x1f#?&]", "", s)[:40]
    return s or default


def validate_inbound(d, cur=None):
    proto = (d.get("protocol") or (cur or {}).get("protocol") or "").lower()
    if proto not in XRAY_PROTOS + ("wireguard", "openvpn"):
        raise ApiError("invalid_value", "protocol must be vless, vmess, trojan, wireguard or openvpn")
    net = (d.get("network") or (cur or {}).get("network") or "").lower()
    sec = (d.get("security") or (cur or {}).get("security") or "none").lower()
    if proto in XRAY_PROTOS:
        if net not in ("tcp", "ws", "grpc", "kcp"):
            net = "tcp"
        if sec not in ("none", "tls"):
            sec = "none"
        if net == "kcp":
            sec = "none"
        if proto == "trojan":
            sec = "tls" if net != "kcp" else "none"
    elif proto == "wireguard":
        net, sec = "udp", "none"
    else:
        net = net if net in ("udp", "tcp") else "udp"
        sec = "tls"
    port = to_int(d.get("port", (cur or {}).get("port", 0)), 0)
    if not 1 <= port <= 65535:
        raise ApiError("invalid_port", "port must be between 1 and 65535")
    if port in STD_PORTS.get(proto, set()):
        raise ApiError("std_port", "standard port %d is not allowed for %s, pick another one" % (port, proto))
    if port == to_int(get_setting("panel_port", "0")):
        raise ApiError("port_in_use", "port %d is used by the panel" % port)
    if port == to_int(get_setting("xray_api_port", "10085")):
        raise ApiError("port_in_use", "port %d is reserved" % port)
    name = clean_name(d.get("name") or (cur or {}).get("name"), "%s-%d" % (proto, port))
    path = str(d.get("path") if d.get("path") is not None else (cur or {}).get("path", "") or "").strip()
    host = str(d.get("host") if d.get("host") is not None else (cur or {}).get("host", "") or "").strip()
    if not HOST_RE.match(host):
        raise ApiError("invalid_value", "invalid host / SNI")
    if net == "ws":
        path = path or "/" + rand_str(8, string.ascii_lowercase + string.digits)
        if not path.startswith("/"):
            path = "/" + path
        if not re.match(r"^/[\w\-./~%]*$", path):
            raise ApiError("invalid_value", "invalid path")
    elif net == "grpc":
        path = path.strip("/") or rand_str(8, string.ascii_lowercase)
        if not re.match(r"^[\w\-.]+$", path):
            raise ApiError("invalid_value", "invalid service name")
    elif net == "kcp":
        path = path or rand_str(10)
        if not re.match(r"^[\w\-.]+$", path):
            raise ApiError("invalid_value", "invalid seed")
    else:
        path = ""
    if proto in ("wireguard", "openvpn"):
        host = ""
    ib = {"name": name, "protocol": proto, "network": net, "security": sec, "port": port, "path": path,
          "host": host, "enabled": 1 if d.get("enabled", (cur or {}).get("enabled", 1)) else 0}
    # conflicts
    with db() as c:
        others = [dict(r) for r in c.execute("SELECT * FROM inbounds WHERE id!=?", ((cur or {}).get("id", 0),))]
    for o in others:
        if o["port"] == port and l4(o) == l4(ib):
            raise ApiError("port_in_use", "port %d/%s is already used by inbound \"%s\"" % (port, l4(ib), o["name"]))
    if proto == "wireguard" and any(o["protocol"] == "wireguard" for o in others):
        raise ApiError("wg_single", "only one WireGuard inbound is supported")
    changed_port = (not cur) or cur["port"] != port or l4(cur) != l4(ib)
    if changed_port:
        lp = listening_ports()
        if lp is not None and (l4(ib), port) in lp:
            raise ApiError("port_in_use", "port %d/%s is already in use by another service" % (port, l4(ib)))
    return ib


def alloc_ovpn_slot():
    used = set()
    with db() as c:
        for r in c.execute("SELECT extra FROM inbounds WHERE protocol='openvpn'"):
            try:
                used.add(json.loads(r["extra"] or "{}").get("slot"))
            except Exception:
                pass
    for i in range(1, 200):
        if i not in used:
            return {"slot": i, "subnet": "10.77.%d.0" % i, "mgmt": 17000 + i}
    raise ApiError("too_many", "too many OpenVPN inbounds")


# ----------------------------------------------------------------------------
# Init / seed
# ----------------------------------------------------------------------------
def init_db(port=None, path=None, user="admin", password=None, host="", https=False, seed=False):
    for d in (DATA_DIR, RUN_DIR, CORES_DIR):
        os.makedirs(d, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    with db_connect() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
    defaults = {
        "secret_key": secrets.token_hex(32), "dns1": "1.1.1.1", "dns2": "8.8.8.8",
        "wg_subnet": "10.66.0.0/24", "xray_api_port": "10085", "auto_cores": "1",
        "server_host": host or "", "sni": "", "sub_base": "", "tls_cert": "", "tls_key": "", "gh_proxy": "",
        "panel_https": "1" if https else "0",
    }
    with db() as c:
        for k, v in defaults.items():
            c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))
    if get_setting("panel_port") is None or port:
        set_settings({"panel_port": port or random.randint(20000, 60000)})
    if get_setting("panel_path") is None or path:
        set_settings({"panel_path": path or rand_str(14, string.ascii_lowercase + string.digits)})
    if not get_setting("wg_priv"):
        priv, pub = wg_genkeys()
        set_settings({"wg_priv": priv, "wg_pub": pub})
    pw = password
    with db() as c:
        row = c.execute("SELECT id FROM admins LIMIT 1").fetchone()
        if not row:
            pw = pw or rand_str(14)
            c.execute("INSERT INTO admins(username,pw_hash) VALUES(?,?)", (user, generate_password_hash(pw)))
        elif password:
            c.execute("UPDATE admins SET username=?, pw_hash=? WHERE id=?",
                      (user, generate_password_hash(password), row["id"]))
    if seed:
        seed_inbounds()
    return pw


def seed_inbounds():
    with db() as c:
        if c.execute("SELECT COUNT(*) n FROM inbounds").fetchone()["n"]:
            return
    wg_port = pick_port("udp")
    ov_port = pick_port("udp", avoid=[wg_port])
    xr_port = pick_port("tcp", avoid=[wg_port, ov_port])
    with db() as c:
        t = now()
        c.execute("INSERT INTO inbounds(name,protocol,network,security,port,path,host,extra,enabled,created) "
                  "VALUES(?,?,?,?,?,?,?,?,1,?)", ("WireGuard", "wireguard", "udp", "none", wg_port, "", "", "{}", t))
        c.execute("INSERT INTO inbounds(name,protocol,network,security,port,path,host,extra,enabled,created) "
                  "VALUES(?,?,?,?,?,?,?,?,1,?)",
                  ("OpenVPN-UDP", "openvpn", "udp", "tls", ov_port, "", "", json.dumps(alloc_ovpn_slot()), t))
        c.execute("INSERT INTO inbounds(name,protocol,network,security,port,path,host,extra,enabled,created) "
                  "VALUES(?,?,?,?,?,?,?,?,1,?)", ("VLESS-TLS", "vless", "tcp", "tls", xr_port, "", "", "{}", t))


# ----------------------------------------------------------------------------
# Flask application
# ----------------------------------------------------------------------------
_login_fails = {}


def ok(**kw):
    kw["ok"] = True
    return jsonify(kw)


def make_app():
    prefix = "/" + get_setting("panel_path", "nova").strip("/")
    app = Flask(__name__, template_folder=os.path.join(APP_DIR, "templates"), static_folder=None)
    app.secret_key = get_setting("secret_key") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_NAME="nova_session", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_PATH=prefix,
                      SESSION_COOKIE_SECURE=get_setting("panel_https", "0") == "1",
                      PERMANENT_SESSION_LIFETIME=7 * 86400, JSON_AS_ASCII=False,
                      TEMPLATES_AUTO_RELOAD=False)
    bp = Blueprint("nova", __name__, static_folder=os.path.join(APP_DIR, "static"), static_url_path="/static")

    def login_required(fn):
        @wraps(fn)
        def w(*a, **kw):
            if not session.get("admin"):
                return jsonify(ok=False, code="unauthorized", msg="login required"), 401
            if request.method not in ("GET", "HEAD") and request.headers.get("X-Nova") != "1":
                return jsonify(ok=False, code="csrf", msg="bad request"), 403
            return fn(*a, **kw)
        return w

    @app.errorhandler(ApiError)
    def on_api_error(e):
        return jsonify(ok=False, code=e.code, msg=e.msg), e.status

    @app.errorhandler(404)
    def on_404(e):
        if request.path.startswith(prefix + "/api") or "/sub/" in request.path:
            return jsonify(ok=False, code="not_found", msg="not found"), 404
        return Response("404 page not found\n", status=404, mimetype="text/plain")

    @app.errorhandler(405)
    def on_405(e):
        return jsonify(ok=False, code="bad_method", msg="method not allowed"), 405

    @app.errorhandler(Exception)
    def on_exc(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException):
            return e
        log.exception("unhandled")
        return jsonify(ok=False, code="server_error", msg="internal error: %s" % e), 500

    @app.after_request
    def headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["X-Frame-Options"] = "DENY"
        if "/static/" not in request.path:
            r.headers["Cache-Control"] = "no-store"
        return r

    def tpl(_tpl, **kw):
        has_font = os.path.exists(os.path.join(APP_DIR, "static", "fonts", "vazirmatn.woff2"))
        return render_template(_tpl, prefix=prefix, v=VERSION, has_font=has_font, **kw)

    # ---- pages -------------------------------------------------------------
    @bp.route("/")
    def index():
        if session.get("admin"):
            return tpl("panel.html")
        return tpl("login.html")

    # ---- auth --------------------------------------------------------------
    @bp.route("/api/login", methods=["POST"])
    def login():
        if request.headers.get("X-Nova") != "1":
            raise ApiError("csrf", "bad request", 403)
        ip = request.remote_addr or "?"
        fails = [t for t in _login_fails.get(ip, []) if t > time.time() - 600]
        if len(fails) >= 8:
            raise ApiError("rate_limited", "too many attempts, try again later", 429)
        d = request.get_json(silent=True) or {}
        with db() as c:
            r = c.execute("SELECT * FROM admins WHERE username=?", (str(d.get("username", "")),)).fetchone()
        if not r or not check_password_hash(r["pw_hash"], str(d.get("password", ""))):
            fails.append(time.time())
            _login_fails[ip] = fails
            time.sleep(0.6)
            raise ApiError("bad_login", "wrong username or password", 401)
        _login_fails.pop(ip, None)
        session.clear()
        session["admin"] = r["username"]
        session.permanent = True
        return ok()

    @bp.route("/api/logout", methods=["POST"])
    def logout():
        session.clear()
        return ok()

    @bp.route("/api/password", methods=["POST"])
    @login_required
    def change_password():
        d = request.get_json(silent=True) or {}
        new = str(d.get("new", ""))
        user = clean_name(d.get("username"), session["admin"])
        if len(new) < 6:
            raise ApiError("weak_password", "new password must be at least 6 characters")
        with db() as c:
            r = c.execute("SELECT * FROM admins WHERE username=?", (session["admin"],)).fetchone()
            if not r or not check_password_hash(r["pw_hash"], str(d.get("current", ""))):
                raise ApiError("bad_login", "current password is wrong", 401)
            c.execute("UPDATE admins SET username=?, pw_hash=? WHERE id=?", (user, generate_password_hash(new), r["id"]))
        session["admin"] = user
        return ok()

    # ---- serializers --------------------------------------------------------
    def sub_base():
        b = get_setting("sub_base", "").rstrip("/")
        if b:
            return b
        proto = request.headers.get("X-Forwarded-Proto") or request.scheme
        return "%s://%s%s" % (proto, request.host, prefix)

    def ser_inbound(r, users=0):
        d = dict(r)
        d.pop("extra", None)
        d["enabled"] = bool(d["enabled"])
        d["transport"] = l4(r)
        d["users"] = users
        return d

    def ser_client(r, ibmap):
        r = dict(r)
        used = r["up"] + r["down"]
        left = None
        if r["expire"]:
            left = max(0, -(-(r["expire"] - now()) // 86400)) if r["expire"] > now() else 0
        ibs = ibmap.get(r["id"], [])
        return {"id": r["id"], "name": r["name"], "token": r["token"], "status": r["status"], "total": r["total"],
                "up": r["up"], "down": r["down"], "used": used, "expire": r["expire"], "days_left": left,
                "note": r["note"], "dynamic": bool(r["dynamic"]), "online": now() - r["last_seen"] < 60,
                "last_seen": r["last_seen"], "created": r["created"], "inbounds": [i["id"] for i in ibs],
                "protocols": sorted({i["protocol"] for i in ibs}),
                "sub_url": "%s/sub/%s" % (sub_base(), r["token"]) if r["dynamic"] else None}

    def ibmap_all(c):
        m = {}
        for r in c.execute("SELECT ci.client_id cid, i.id, i.protocol, i.name FROM client_inbounds ci "
                           "JOIN inbounds i ON i.id=ci.inbound_id"):
            m.setdefault(r["cid"], []).append({"id": r["id"], "protocol": r["protocol"], "name": r["name"]})
        return m

    def get_client(cid):
        with db() as c:
            r = c.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone()
        if not r:
            raise ApiError("not_found", "user not found", 404)
        return dict(r)

    # ---- overview / system -----------------------------------------------------
    @bp.route("/api/overview")
    @login_required
    def overview():
        with db() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM clients")]
            st = {"total": len(rows), "active": 0, "online": 0, "expired": 0, "limited": 0, "disabled": 0}
            tu = td = 0
            for r in rows:
                st[r["status"]] = st.get(r["status"], 0) + 1
                if now() - r["last_seen"] < 60:
                    st["online"] += 1
                tu += r["up"]
                td += r["down"]
            since = now() // 3600 * 3600 - 23 * 3600
            t = c.execute("SELECT COALESCE(SUM(up),0) u, COALESCE(SUM(down),0) d FROM traffic WHERE hour>=?",
                          (since,)).fetchone()
            protos = [dict(r) for r in c.execute(
                "SELECT i.protocol p, COUNT(DISTINCT ci.client_id) n FROM inbounds i "
                "LEFT JOIN client_inbounds ci ON ci.inbound_id=i.id GROUP BY i.protocol")]
            ibc = c.execute("SELECT COUNT(*) n, COALESCE(SUM(enabled),0) e FROM inbounds").fetchone()
        top = sorted(rows, key=lambda r: r["up"] + r["down"], reverse=True)[:6]
        return ok(clients=st, traffic={"up": tu, "down": td, "day_up": t["u"], "day_down": t["d"]},
                  protocols=protos, inbounds={"total": ibc["n"], "enabled": ibc["e"]},
                  top=[{"id": r["id"], "name": r["name"], "used": r["up"] + r["down"], "total": r["total"],
                        "status": r["status"]} for r in top],
                  cores=core_status(), host=server_host(), version=VERSION)

    @bp.route("/api/system")
    @login_required
    def system():
        return ok(**sys_stats())

    @bp.route("/api/traffic")
    @login_required
    def traffic():
        rng = request.args.get("range", "24h")
        cid = to_int(request.args.get("client", 0), 0)
        return ok(**traffic_series(cid or None, rng if rng in ("24h", "7d", "30d") else "24h"))

    # ---- clients ---------------------------------------------------------------
    @bp.route("/api/clients", methods=["GET"])
    @login_required
    def clients_list():
        with db() as c:
            rows = c.execute("SELECT * FROM clients ORDER BY id DESC").fetchall()
            m = ibmap_all(c)
        return ok(clients=[ser_client(r, m) for r in rows])

    def parse_inbound_ids(d):
        ids = d.get("inbounds")
        with db() as c:
            valid = {r["id"] for r in c.execute("SELECT id FROM inbounds")}
        if not isinstance(ids, list):
            return None
        return [i for i in {to_int(x) for x in ids} if i in valid]

    @bp.route("/api/clients", methods=["POST"])
    @login_required
    def clients_create():
        d = request.get_json(silent=True) or {}
        base = clean_name(d.get("name"), "user")
        days = to_int(d.get("days", 0), 0, 0, 36500)
        gb = to_float(d.get("gb", 0), 0, 0, 1048576)
        count = to_int(d.get("count", 1), 1, 1, 100)
        ids = parse_inbound_ids(d)
        if ids is None or not ids:
            raise ApiError("no_inbounds", "select at least one inbound")
        dynamic = 1 if d.get("dynamic", True) else 0
        note = str(d.get("note", ""))[:200]
        created = []
        t = now()
        with db() as c:
            for i in range(count):
                name = base if count == 1 else "%s-%d" % (base, i + 1)
                cur = c.execute(
                    "INSERT INTO clients(name,uuid,password,token,total,expire,status,dynamic,note,created) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (name, str(uuid.uuid4()), rand_str(18), rand_str(22), int(gb * 1024 ** 3),
                     t + days * 86400 if days else 0, "active", dynamic, note, t))
                cid = cur.lastrowid
                for ib in ids:
                    c.execute("INSERT INTO client_inbounds(client_id,inbound_id) VALUES(?,?)", (cid, ib))
                if any(r["protocol"] == "wireguard" for r in c.execute(
                        "SELECT protocol FROM inbounds WHERE id IN (%s)" % ",".join("?" * len(ids)), ids)):
                    ensure_wg_client(c, cid)
                created.append(cid)
        warnings = apply_all()
        with db() as c:
            m = ibmap_all(c)
            rows = [c.execute("SELECT * FROM clients WHERE id=?", (i,)).fetchone() for i in created]
        return ok(clients=[ser_client(r, m) for r in rows], warnings=warnings)

    @bp.route("/api/clients/<int:cid>", methods=["GET"])
    @login_required
    def client_detail(cid):
        c = get_client(cid)
        with db() as cx:
            m = ibmap_all(cx)
        host = server_host()
        return ok(client=ser_client(c, m), configs=client_configs(c, host), host=host)

    @bp.route("/api/clients/<int:cid>", methods=["PUT"])
    @login_required
    def client_update(cid):
        d = request.get_json(silent=True) or {}
        cur = get_client(cid)
        sets, vals = [], []
        if "name" in d:
            sets.append("name=?")
            vals.append(clean_name(d["name"], cur["name"]))
        if "note" in d:
            sets.append("note=?")
            vals.append(str(d["note"])[:200])
        if "gb" in d:
            sets.append("total=?")
            vals.append(int(to_float(d["gb"], 0, 0, 1048576) * 1024 ** 3))
        if "days" in d and d["days"] is not None and str(d["days"]) != "":
            days = to_int(d["days"], 0, 0, 36500)
            sets.append("expire=?")
            vals.append(now() + days * 86400 if days else 0)
        if "dynamic" in d:
            sets.append("dynamic=?")
            vals.append(1 if d["dynamic"] else 0)
        if "enabled" in d:
            sets.append("status=?")
            vals.append("active" if d["enabled"] else "disabled")
        ids = parse_inbound_ids(d) if "inbounds" in d else None
        if "inbounds" in d and not ids:
            raise ApiError("no_inbounds", "select at least one inbound")
        with db() as c:
            if sets:
                c.execute("UPDATE clients SET %s WHERE id=?" % ",".join(sets), vals + [cid])
            if ids is not None:
                c.execute("DELETE FROM client_inbounds WHERE client_id=?", (cid,))
                for ib in ids:
                    c.execute("INSERT INTO client_inbounds(client_id,inbound_id) VALUES(?,?)", (cid, ib))
                if any(r["protocol"] == "wireguard" for r in c.execute(
                        "SELECT protocol FROM inbounds WHERE id IN (%s)" % ",".join("?" * len(ids)), ids)):
                    ensure_wg_client(c, cid)
            r = dict(c.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone())
            if r["status"] != "disabled":
                c.execute("UPDATE clients SET status=? WHERE id=?", (eval_status(r), cid))
            else:
                pass
        return ok(warnings=apply_all())

    @bp.route("/api/clients/<int:cid>", methods=["DELETE"])
    @login_required
    def client_delete(cid):
        get_client(cid)
        with db() as c:
            c.execute("UPDATE clients SET status='disabled' WHERE id=?", (cid,))
        warnings = apply_all()
        with db() as c:
            c.execute("DELETE FROM traffic WHERE client_id=?", (cid,))
            c.execute("DELETE FROM clients WHERE id=?", (cid,))
        for ext in (".crt", ".key"):
            try:
                os.remove(os.path.join(PKI_DIR, "clients", "c%d%s" % (cid, ext)))
            except OSError:
                pass
        return ok(warnings=warnings)

    @bp.route("/api/clients/<int:cid>/reset", methods=["POST"])
    @login_required
    def client_reset(cid):
        get_client(cid)
        with db() as c:
            c.execute("UPDATE clients SET up=0, down=0 WHERE id=?", (cid,))
            r = dict(c.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone())
            if r["status"] != "disabled":
                c.execute("UPDATE clients SET status=? WHERE id=?", (eval_status(r), cid))
        return ok(warnings=apply_all())

    @bp.route("/api/clients/<int:cid>/extend", methods=["POST"])
    @login_required
    def client_extend(cid):
        cur = get_client(cid)
        days = to_int((request.get_json(silent=True) or {}).get("days", 30), 30, 1, 36500)
        base = max(now(), cur["expire"]) if cur["expire"] else now()
        with db() as c:
            c.execute("UPDATE clients SET expire=? WHERE id=?", (base + days * 86400, cid))
            r = dict(c.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone())
            if r["status"] != "disabled":
                c.execute("UPDATE clients SET status=? WHERE id=?", (eval_status(r), cid))
        return ok(warnings=apply_all())

    @bp.route("/api/clients/<int:cid>/toggle", methods=["POST"])
    @login_required
    def client_toggle(cid):
        cur = get_client(cid)
        with db() as c:
            if cur["status"] == "disabled":
                c.execute("UPDATE clients SET status='active' WHERE id=?", (cid,))
                r = dict(c.execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone())
                c.execute("UPDATE clients SET status=? WHERE id=?", (eval_status(r), cid))
            else:
                c.execute("UPDATE clients SET status='disabled' WHERE id=?", (cid,))
        return ok(warnings=apply_all())

    @bp.route("/api/clients/<int:cid>/file/<int:iid>")
    @login_required
    def client_file_dl(cid, iid):
        c = get_client(cid)
        text, fn = client_file(c, iid, server_host())
        return Response(text, mimetype="application/octet-stream",
                        headers={"Content-Disposition": 'attachment; filename="%s"' % fn})

    def qr_response(text):
        try:
            import segno
        except ImportError:
            raise ApiError("no_qr", "QR support is not installed", 404)
        svg = segno.make(text, error="l").svg_inline(scale=6, border=2, dark="#0b1020", light="#ffffff")
        m = re.search(r'width="(\d+)" height="(\d+)"', svg)
        if m:
            svg = svg.replace('<svg ', '<svg viewBox="0 0 %s %s" ' % (m.group(1), m.group(2)), 1)
            svg = re.sub(r' width="\d+" height="\d+"', '', svg, count=1)
        return Response(svg, mimetype="image/svg+xml")

    @bp.route("/api/clients/<int:cid>/qr/<idx>")
    @login_required
    def client_qr(cid, idx):
        c = get_client(cid)
        if idx == "sub":
            if not c["dynamic"]:
                raise ApiError("not_found", "no subscription", 404)
            return qr_response("%s/sub/%s" % (sub_base(), c["token"]))
        cfgs = client_configs(c, server_host())
        i = to_int(idx, -1)
        if not 0 <= i < len(cfgs) or not cfgs[i]["qr"]:
            raise ApiError("not_found", "no QR for this config", 404)
        return qr_response(cfgs[i]["qr"])

    # ---- inbounds ---------------------------------------------------------------
    @bp.route("/api/inbounds", methods=["GET"])
    @login_required
    def inbounds_list():
        with db() as c:
            rows = c.execute("SELECT * FROM inbounds ORDER BY id").fetchall()
            cnt = {r["inbound_id"]: r["n"] for r in c.execute(
                "SELECT inbound_id, COUNT(*) n FROM client_inbounds GROUP BY inbound_id")}
        return ok(inbounds=[ser_inbound(r, cnt.get(r["id"], 0)) for r in rows])

    @bp.route("/api/inbounds", methods=["POST"])
    @login_required
    def inbounds_create():
        ib = validate_inbound(request.get_json(silent=True) or {})
        with db() as c:
            if c.execute("SELECT COUNT(*) n FROM inbounds").fetchone()["n"] >= 60:
                raise ApiError("too_many", "inbound limit reached")
        extra = alloc_ovpn_slot() if ib["protocol"] == "openvpn" else {}
        with db() as c:
            cur = c.execute("INSERT INTO inbounds(name,protocol,network,security,port,path,host,extra,enabled,created) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (ib["name"], ib["protocol"], ib["network"], ib["security"], ib["port"], ib["path"],
                             ib["host"], json.dumps(extra), ib["enabled"], now()))
            iid = cur.lastrowid
        return ok(id=iid, warnings=apply_all())

    @bp.route("/api/inbounds/<int:iid>", methods=["PUT"])
    @login_required
    def inbounds_update(iid):
        with db() as c:
            r = c.execute("SELECT * FROM inbounds WHERE id=?", (iid,)).fetchone()
        if not r:
            raise ApiError("not_found", "inbound not found", 404)
        cur = dict(r)
        d = request.get_json(silent=True) or {}
        if cur["protocol"] != (d.get("protocol") or cur["protocol"]):
            raise ApiError("invalid_value", "protocol cannot be changed, create a new inbound")
        ib = validate_inbound(d, cur)
        with db() as c:
            c.execute("UPDATE inbounds SET name=?,network=?,security=?,port=?,path=?,host=?,enabled=? WHERE id=?",
                      (ib["name"], ib["network"], ib["security"], ib["port"], ib["path"], ib["host"], ib["enabled"], iid))
        return ok(warnings=apply_all())

    @bp.route("/api/inbounds/<int:iid>", methods=["DELETE"])
    @login_required
    def inbounds_delete(iid):
        with db() as c:
            if not c.execute("SELECT 1 FROM inbounds WHERE id=?", (iid,)).fetchone():
                raise ApiError("not_found", "inbound not found", 404)
            c.execute("DELETE FROM inbounds WHERE id=?", (iid,))
        return ok(warnings=apply_all())

    @bp.route("/api/ports/check")
    @login_required
    def ports_check():
        port = to_int(request.args.get("port", 0), 0)
        net = request.args.get("net", "tcp")
        proto = request.args.get("protocol", "")
        iid = to_int(request.args.get("id", 0), 0)
        if not 1 <= port <= 65535:
            return ok(free=False, reason="invalid_port")
        if port in STD_PORTS.get(proto, set()):
            return ok(free=False, reason="std_port")
        if port in (to_int(get_setting("panel_port", "0")), to_int(get_setting("xray_api_port", "10085"))):
            return ok(free=False, reason="port_in_use")
        fake = {"protocol": proto or "vless", "network": net}
        with db() as c:
            for o in c.execute("SELECT * FROM inbounds WHERE id!=?", (iid,)):
                if o["port"] == port and l4(dict(o)) == l4(fake):
                    return ok(free=False, reason="port_in_use")
            own = c.execute("SELECT * FROM inbounds WHERE id=?", (iid,)).fetchone()
        if own and own["port"] == port and l4(dict(own)) == l4(fake):
            return ok(free=True)
        lp = listening_ports()
        if lp is not None and (l4(fake), port) in lp:
            return ok(free=False, reason="port_in_use")
        return ok(free=True)

    @bp.route("/api/ports/random")
    @login_required
    def ports_random():
        return ok(port=pick_port(request.args.get("net", "tcp")))

    # ---- cores --------------------------------------------------------------------
    @bp.route("/api/cores")
    @login_required
    def cores():
        return ok(cores=core_status())

    @bp.route("/api/cores/<name>/<action>", methods=["POST"])
    @login_required
    def cores_action(name, action):
        if name not in ("xray", "wireguard", "openvpn") or action not in ("install", "update", "restart", "stop"):
            raise ApiError("not_found", "unknown core or action", 404)
        run_job(name, action)
        return ok()

    @bp.route("/api/cores/<name>/log")
    @login_required
    def cores_log(name):
        if name == "xray":
            rc, out = sh(["journalctl", "-u", "nova-xray", "-n", "80", "--no-pager"])
        elif name == "wireguard":
            rc, out = sh(["wg", "show", WG_IFACE])
        elif name == "openvpn":
            rc, out = sh(["journalctl", "-u", "nova-ovpn@*", "-n", "80", "--no-pager"])
        else:
            raise ApiError("not_found", "unknown core", 404)
        return ok(log=out.strip()[-6000:] or "(empty)")

    @bp.route("/api/apply", methods=["POST"])
    @login_required
    def apply_route():
        return ok(warnings=apply_all())

    # ---- settings -----------------------------------------------------------------------
    SETTING_KEYS = ("server_host", "sni", "dns1", "dns2", "sub_base", "tls_cert", "tls_key", "gh_proxy", "auto_cores")

    @bp.route("/api/settings", methods=["GET"])
    @login_required
    def settings_get():
        s = {k: get_setting(k, "") for k in SETTING_KEYS}
        s["panel_port"] = to_int(get_setting("panel_port", "0"))
        s["panel_path"] = get_setting("panel_path", "")
        s["panel_https"] = get_setting("panel_https", "0") == "1"
        s["auto_cores"] = get_setting("auto_cores", "1") == "1"
        s["detected_ip"] = _ip_cache["v"] or ""
        s["username"] = session.get("admin")
        return ok(settings=s, version=VERSION)

    @bp.route("/api/settings", methods=["PUT"])
    @login_required
    def settings_put():
        d = request.get_json(silent=True) or {}
        upd = {}
        for k in ("server_host", "sni", "sub_base", "gh_proxy"):
            if k in d:
                v = str(d[k]).strip()
                if k in ("server_host", "sni") and not HOST_RE.match(v):
                    raise ApiError("invalid_value", "invalid %s" % k)
                if k in ("sub_base", "gh_proxy") and v and not re.match(r"^https?://", v):
                    raise ApiError("invalid_value", "%s must start with http:// or https://" % k)
                upd[k] = v
        for k in ("dns1", "dns2"):
            if k in d:
                v = str(d[k]).strip()
                if v and not is_ip(v):
                    raise ApiError("invalid_value", "DNS must be an IP address")
                upd[k] = v
        for k in ("tls_cert", "tls_key"):
            if k in d:
                v = str(d[k]).strip()
                if v and not os.path.isfile(v):
                    raise ApiError("invalid_value", "file not found: %s" % v)
                upd[k] = v
        if "auto_cores" in d:
            upd["auto_cores"] = "1" if d["auto_cores"] else "0"
        restart = False
        if "panel_port" in d and to_int(d["panel_port"]) != to_int(get_setting("panel_port", "0")):
            p = to_int(d["panel_port"], 0)
            if not 1024 <= p <= 65535:
                raise ApiError("invalid_port", "panel port must be between 1024 and 65535")
            with db() as c:
                if c.execute("SELECT 1 FROM inbounds WHERE port=?", (p,)).fetchone():
                    raise ApiError("port_in_use", "port %d is used by an inbound" % p)
            upd["panel_port"] = p
            restart = True
        if "panel_path" in d and str(d["panel_path"]).strip("/") != get_setting("panel_path", ""):
            pth = str(d["panel_path"]).strip().strip("/")
            if not re.match(r"^[A-Za-z0-9_-]{4,40}$", pth):
                raise ApiError("invalid_value", "path must be 4-40 chars: letters, digits, - or _")
            upd["panel_path"] = pth
            restart = True
        if "panel_https" in d and bool(d["panel_https"]) != (get_setting("panel_https", "0") == "1"):
            upd["panel_https"] = "1" if d["panel_https"] else "0"
            restart = True
        set_settings(upd)
        warnings = apply_all()
        if restart:
            def later():
                time.sleep(1.5)
                if HAS_SYSTEMD:
                    sh(["systemctl", "restart", "nova-panel"])
                else:
                    os._exit(3)
            threading.Thread(target=later, daemon=True).start()
        return ok(restart=restart, warnings=warnings, panel_port=to_int(get_setting("panel_port", "0")),
                  panel_path=get_setting("panel_path", ""))

    # ---- public subscription ----------------------------------------------------------------
    def sub_client(token):
        with db() as c:
            r = c.execute("SELECT * FROM clients WHERE token=? AND dynamic=1", (token,)).fetchone()
        if not r:
            abort(404)
        return dict(r)

    def userinfo(c):
        parts = ["upload=%d" % c["up"], "download=%d" % c["down"]]
        if c["total"]:
            parts.append("total=%d" % c["total"])
        if c["expire"]:
            parts.append("expire=%d" % c["expire"])
        return "; ".join(parts)

    CLIENT_UA = re.compile(r"(v2ray|hiddify|streisand|clash|sing-?box|nekobox|nekoray|shadowrocket|quantumult|surge|"
                           r"v2box|foxray|karing|happ|okhttp|dart|wireguard|flclash|mihomo|loon)", re.I)

    @bp.route("/sub/<token>")
    def sub_main(token):
        c = sub_client(token)
        fmt = request.args.get("format", "")
        ua = request.headers.get("User-Agent", "")
        html = fmt == "html" or (not fmt and "text/html" in request.headers.get("Accept", "")
                                 and not CLIENT_UA.search(ua))
        if html:
            return tpl("sub.html", token=token, name=c["name"])
        host = server_host()
        lines = []
        if c["status"] == "active":
            for cfg in client_configs(c, host):
                if cfg["link"]:
                    lines.append(cfg["link"])
        else:
            label = {"expired": "Expired", "limited": "Traffic finished", "disabled": "Disabled"}.get(c["status"], "Inactive")
            lines.append("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?encryption=none&type=tcp&security=none#%s"
                         % q("\u26d4 " + label))
        body = "\n".join(lines)
        if fmt != "raw":
            body = base64.b64encode(body.encode()).decode()
        resp = make_response(body)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        resp.headers["Subscription-Userinfo"] = userinfo(c)
        resp.headers["Profile-Update-Interval"] = "6"
        resp.headers["Profile-Title"] = "base64:" + base64.b64encode(("Nova - " + c["name"]).encode()).decode()
        return resp

    @bp.route("/sub/<token>/info")
    def sub_info(token):
        c = sub_client(token)
        host = server_host()
        cfgs = client_configs(c, host) if c["status"] == "active" else []
        for i, cfg in enumerate(cfgs):
            cfg["idx"] = i
            cfg["has_qr"] = bool(cfg["qr"])
            cfg.pop("qr", None)
        used = c["up"] + c["down"]
        left = None
        if c["expire"]:
            left = max(0, -(-(c["expire"] - now()) // 86400)) if c["expire"] > now() else 0
        return ok(name=c["name"], status=c["status"], up=c["up"], down=c["down"], used=used, total=c["total"],
                  expire=c["expire"], days_left=left, created=c["created"], configs=cfgs, host=host,
                  sub_url="%s/sub/%s" % (sub_base(), token), server_time=now())

    @bp.route("/sub/<token>/traffic")
    def sub_traffic(token):
        c = sub_client(token)
        rng = request.args.get("range", "24h")
        return ok(**traffic_series(c["id"], rng if rng in ("24h", "7d", "30d") else "24h"))

    @bp.route("/sub/<token>/ping")
    def sub_ping(token):
        sub_client(token)
        return ok(t=round(time.time() * 1000))

    @bp.route("/sub/<token>/file/<int:iid>")
    def sub_file(token, iid):
        c = sub_client(token)
        if c["status"] != "active":
            abort(404)
        text, fn = client_file(c, iid, server_host())
        return Response(text, mimetype="application/octet-stream",
                        headers={"Content-Disposition": 'attachment; filename="%s"' % fn})

    @bp.route("/sub/<token>/qr/<idx>")
    def sub_qr(token, idx):
        c = sub_client(token)
        if idx == "sub":
            return qr_response("%s/sub/%s" % (sub_base(), token))
        if c["status"] != "active":
            abort(404)
        cfgs = client_configs(c, server_host())
        i = to_int(idx, -1)
        if not 0 <= i < len(cfgs) or not cfgs[i]["qr"]:
            abort(404)
        return qr_response(cfgs[i]["qr"])

    app.register_blueprint(bp, url_prefix=prefix)
    return app


# ----------------------------------------------------------------------------
# Serve / CLI
# ----------------------------------------------------------------------------
def panel_url(host=None):
    https = get_setting("panel_https", "0") == "1"
    h = host or get_setting("server_host", "") or _ip_cache["v"] or "SERVER_IP"
    return "%s://%s:%s/%s/" % ("https" if https else "http", fmt_host(h), get_setting("panel_port"),
                               get_setting("panel_path"))


def start_background():
    threading.Thread(target=detect_public_ip, daemon=True).start()

    def boot():
        time.sleep(2)
        try:
            ensure_units()
            w = apply_all()
            for x in w:
                log.warning("apply: %s", x)
        except Exception:
            log.exception("boot apply")
    threading.Thread(target=boot, daemon=True).start()
    threading.Thread(target=collector_loop, daemon=True).start()
    ensure_cores_background()


def serve(dev=False):
    app = make_app()
    start_background()
    port = to_int(get_setting("panel_port", "8000"), 8000)
    https = get_setting("panel_https", "0") == "1"
    log.info("Nova Panel %s listening on %s", VERSION, panel_url())
    if dev:
        app.run(host="0.0.0.0", port=port, threaded=True, debug=False)
        return
    try:
        from cheroot.wsgi import Server
    except ImportError:
        app.run(host="0.0.0.0", port=port, threaded=True)
        return
    srv = Server(("0.0.0.0", port), app, numthreads=24, request_queue_size=256, timeout=30)
    if https:
        from cheroot.ssl.builtin import BuiltinSSLAdapter
        os.makedirs(TLS_DIR, exist_ok=True)
        crt, key = os.path.join(TLS_DIR, "panel.crt"), os.path.join(TLS_DIR, "panel.key")
        if not os.path.exists(crt):
            rc, out = sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                          "-days", "3650", "-subj", "/CN=nova-panel"], timeout=60)
            if rc != 0:
                raise SystemExit("could not create panel certificate: " + out)
            os.chmod(key, 0o600)
        srv.ssl_adapter = BuiltinSSLAdapter(crt, key)
    try:
        srv.start()
    except KeyboardInterrupt:
        srv.stop()


def main():
    ap = argparse.ArgumentParser(description="Nova Panel")
    ap.add_argument("--init", action="store_true", help="create database and default settings")
    ap.add_argument("--serve", action="store_true", help="run the panel")
    ap.add_argument("--dev", action="store_true", help="use the Flask development server")
    ap.add_argument("--port", type=int)
    ap.add_argument("--path")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password")
    ap.add_argument("--host", default="")
    ap.add_argument("--https", action="store_true")
    ap.add_argument("--seed", action="store_true", help="create the default inbounds")
    ap.add_argument("--reset-admin", metavar="USER", help="set a new random admin password")
    ap.add_argument("--info", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--cores", action="store_true", help="download and install all cores now")
    a = ap.parse_args()
    if a.cores:
        for name in ("wireguard", "openvpn", "xray"):
            try:
                print("[nova] installing %s ..." % name, flush=True)
                install_core(name)
                print("[nova] %s ok" % name, flush=True)
            except Exception as e:
                print("[nova] %s failed: %s" % (name, e), flush=True)
        for w in JOBS.values():
            for line in w["log"][-3:]:
                print("   ", line)
        return
    if a.init:
        pw = init_db(a.port, a.path, a.user, a.password, a.host, a.https, a.seed)
        print("PANEL_URL=" + panel_url())
        print("PANEL_USER=" + a.user)
        if pw:
            print("PANEL_PASS=" + pw)
    elif a.reset_admin:
        pw = rand_str(14)
        with db() as c:
            if c.execute("SELECT COUNT(*) n FROM admins").fetchone()["n"]:
                c.execute("UPDATE admins SET username=?, pw_hash=?", (a.reset_admin, generate_password_hash(pw)))
            else:
                c.execute("INSERT INTO admins(username,pw_hash) VALUES(?,?)", (a.reset_admin, generate_password_hash(pw)))
        print("PANEL_URL=" + panel_url())
        print("PANEL_USER=" + a.reset_admin)
        print("PANEL_PASS=" + pw)
    elif a.info:
        print("PANEL_URL=" + panel_url())
    elif a.apply:
        for w in apply_all():
            print("warning:", w)
    elif a.serve:
        serve(a.dev)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
