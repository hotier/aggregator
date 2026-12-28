#!/usr/bin/env python3
import base64
import collections
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import yaml

API = "127.0.0.1:9091"
TEST_URL = "https://www.gstatic.com/generate_204"
# 0 or negative: keep every proxy (no truncation); set TOP_N env to cap the list
TOP_N = int(os.getenv("TOP_N", "0"))
TIMEOUT_MS = int(os.getenv("DELAY_TIMEOUT_MS", "3000"))
# optional explicit path for the mixed/base64 subscription to reorder alongside clash.yaml
V2RAY_PATH = os.getenv("V2RAY_PATH", "").strip()
AUTO_GROUP = "自动测速"
MANUAL_GROUP = "手动选择"

SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb",
    "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr",
    "aes-256-ctr", "rc4-md5", "chacha20-ietf", "xchacha20",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "aes-128-ccm", "aes-192-ccm",
    "aes-256-ccm", "aes-128-gcm-siv", "aes-256-gcm-siv", "chacha20",
    "chacha8-ietf-poly1305", "xchacha8-ietf-poly1305", "lea-128-gcm",
    "lea-192-gcm", "lea-256-gcm", "rabbit128-poly1305", "aegis-128l",
    "aegis-256", "aez-384", "deoxys-ii-256-128", "none",
}
VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}
KNOWN_TYPES = {
    "anytls", "direct", "dns", "reject", "rematch", "http", "socks5",
    "hysteria", "hysteria2", "mieru", "easytier", "tailscale",
    "zerotier", "tuic", "shadowquic", "ss", "ssr", "snell", "ssh",
    "sudoku", "trojan", "trusttunnel", "gost-relay", "vless", "vmess",
    "wireguard", "openvpn", "masque",
}


def _mlkem_key_ok(raw):
    if len(raw) == 32:  # X25519 public key
        return True
    if len(raw) != 1184:  # ML-KEM-768 encapsulation key: 3 * 384-byte polynomials + 32-byte seed
        return False
    for poly in range(3):
        chunk = raw[poly * 384:(poly + 1) * 384]
        for i in range(0, 384, 3):
            b0, b1, b2 = chunk[i], chunk[i + 1], chunk[i + 2]
            # 12-bit coefficients packed little-endian must be < q (3329), otherwise mihomo
            # refuses to load the whole config ("mlkem: invalid polynomial encoding")
            if (b0 | ((b1 & 0x0F) << 8)) >= 3329 or ((b1 >> 4) | (b2 << 4)) >= 3329:
                return False
    return True


def _encryption_ok(encryption):
    if encryption in ("", None, "none"):
        return True
    parts = str(encryption).strip().split(".")
    if (len(parts) < 4 or parts[0] != "mlkem768x25519plus"
            or parts[1] not in ("native", "xorpub", "random")
            or parts[2] not in ("1rtt", "0rtt")):
        return False
    for key in parts[3:]:
        if len(key) < 20:  # padding component
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            return False
        try:
            raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
        except Exception:
            return False
        if not _mlkem_key_ok(raw):
            return False
    return True


def unsafe_reason(proxy):
    if not isinstance(proxy, dict):
        return "not-a-dict"
    if not str(proxy.get("name", "")).strip():
        return "no-name"
    if not str(proxy.get("type", "")).strip():
        return "no-type"
    if not str(proxy.get("server", "")).strip():
        return "no-server"
    try:
        if not 0 < int(proxy.get("port")) <= 65535:
            return "bad-port"
    except (TypeError, ValueError):
        return "bad-port"
    if not _encryption_ok(proxy.get("encryption", "")):
        return "bad-vless-encryption"
    ptype = str(proxy.get("type", "")).strip().lower()
    if ptype not in KNOWN_TYPES:
        return "unknown-type"
    if ptype == "ss" and proxy.get("cipher") not in SS_CIPHERS:
        return "bad-ss-cipher"
    if ptype == "vmess" and proxy.get("cipher") not in VMESS_CIPHERS:
        return "bad-vmess-cipher"
    flow = proxy.get("flow", "")
    if flow:
        if str(flow)[:16] == "xtls-rprx-vision":
            proxy["flow"] = "xtls-rprx-vision"
        else:
            return "bad-flow"
    reality = proxy.get("reality-opts")
    if reality is not None:
        if not isinstance(reality, dict):
            return "bad-reality-opts"
        public_key = str(reality.get("public-key", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", public_key or ""):
            return "bad-reality-public-key"
        try:
            decoded = base64.urlsafe_b64decode(
                public_key + "=" * (-len(public_key) % 4))
        except Exception:
            return "bad-reality-public-key"
        if len(decoded) != 32:
            return "bad-reality-public-key"
        short_id = reality.get("short-id", "")
        if short_id not in ("", None):
            try:
                if len(bytes.fromhex(str(short_id))) > 8:
                    return "bad-reality-short-id"
            except ValueError:
                return "bad-reality-short-id"
    fingerprint = proxy.get("fingerprint")
    if fingerprint not in (None, ""):
        cleaned = str(fingerprint).replace(":", "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
            return "bad-fingerprint"
        proxy["fingerprint"] = cleaned
    return None


def sanitize(proxies):
    kept, reasons = [], collections.Counter()
    seen_names = {AUTO_GROUP, MANUAL_GROUP}
    for proxy in proxies:
        reason = unsafe_reason(proxy)
        if reason:
            reasons[reason] += 1
            continue
        name = str(proxy["name"])
        if name in seen_names:
            suffix = 2
            while "{}-{}".format(name, suffix) in seen_names:
                suffix += 1
            proxy = dict(proxy)
            proxy["name"] = "{}-{}".format(name, suffix)
            name = proxy["name"]
        seen_names.add(name)
        kept.append(proxy)
    return kept, reasons


def categorize(message):
    text = str(message).lower()
    if "timeout" in text or "deadline" in text:
        return "timeout"
    if "no such host" in text or "dns" in text or "name resolution" in text:
        return "dns"
    if "connection refused" in text:
        return "refused"
    if "certificate" in text or "tls" in text or "handshake" in text:
        return "tls"
    if "reset" in text or "eof" in text or "broken pipe" in text:
        return "reset/eof"
    if "i/o" in text or "dial" in text or "connect" in text:
        return "connect"
    if "delay test" in text:
        return "delay-test-error"
    return "other"


def measure(name):
    url = "http://{}/proxies/{}/delay?timeout={}&url={}".format(
        API, urllib.parse.quote(name, safe=""), TIMEOUT_MS,
        urllib.parse.quote(TEST_URL, safe=""))
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT_MS / 1000 + 5) as r:
            delay = json.loads(r.read()).get("delay", -1)
        if isinstance(delay, int) and delay > 0:
            return delay, None
        return None, "no-delay"
    except urllib.error.HTTPError as e:
        try:
            message = json.loads(e.read()).get("message", "")
        except Exception:
            message = ""
        return None, categorize(message) if message else "http-{}".format(e.code)
    except Exception as e:
        return None, categorize(e)


def load_yaml(path):
    class Loader(yaml.SafeLoader):
        pass
    Loader.add_multi_constructor(
        "", lambda loader, suffix, node: loader.construct_scalar(node))
    with open(path, encoding="utf8") as f:
        return yaml.load(f, Loader=Loader) or {}


def build_groups(proxies):
    names = [str(p["name"]) for p in proxies]
    auto_members = names if names else ["DIRECT"]
    groups = [
        {
            "name": MANUAL_GROUP,
            "type": "select",
            "proxies": [AUTO_GROUP] + names,
        },
        {
            "name": AUTO_GROUP,
            "type": "url-test",
            "proxies": auto_members,
            "url": TEST_URL,
            "interval": 300,
            "tolerance": 50,
            "lazy": True,
        },
    ]
    return groups, ["MATCH,{}".format(MANUAL_GROUP)]


def trim(items):
    return items[:TOP_N] if TOP_N > 0 else items


def uri_key(uri):
    """(scheme, server, port, credential) of a share URI, or None if unknown."""
    try:
        scheme, _, body = uri.partition("://")
        scheme = scheme.strip().lower()
        body = body.split("#", 1)[0]
        if scheme == "vmess":
            payload = body.split("?", 1)[0]
            data = json.loads(
                base64.b64decode(payload + "=" * (-len(payload) % 4)).decode("utf-8", "replace"))
            return (
                scheme,
                str(data.get("add", "")).strip().lower(),
                int(data.get("port", 0)),
                str(data.get("id", "")).strip().lower(),
            )
        authhost = body.split("?", 1)[0]
        if "@" not in authhost:
            return None
        cred, hp = authhost.rsplit("@", 1)
        cred = urllib.parse.unquote(cred)
        if hp.startswith("["):
            host, _, port = hp[1:].partition("]:")
        else:
            host, _, port = hp.rpartition(":")
        if scheme in ("vless", "vmess"):
            cred = cred.lower()
        return (scheme, host.strip().lower(), int(port), cred)
    except Exception:
        return None


def proxy_key(proxy):
    """(type, server, port, credential) of a clash proxy, compatible with uri_key."""
    kind = str(proxy.get("type", "")).strip().lower()
    server = str(proxy.get("server", "")).strip().lower()
    try:
        port = int(proxy.get("port"))
    except (TypeError, ValueError):
        return None
    if kind in ("vless", "vmess"):
        cred = str(proxy.get("uuid", "")).lower()
    elif kind in ("trojan", "hysteria2", "anytls"):
        cred = str(proxy.get("password", proxy.get("auth", "")))
    elif kind == "ss":
        cred = "{}:{}".format(proxy.get("cipher", ""), proxy.get("password", ""))
    else:
        cred = ""
    return (kind, server, port, urllib.parse.unquote(cred))


def reorder_v2ray(clash_path, proxies):
    """Rewrite the base64 mixed subscription in the same (speed-sorted) order as clash.yaml."""
    v2ray_path = V2RAY_PATH or os.path.join(os.path.dirname(os.path.abspath(clash_path)), "v2ray.txt")
    if not os.path.exists(v2ray_path):
        return
    try:
        raw = open(v2ray_path, "rb").read().decode("utf-8", "replace").strip()
        text = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    except Exception as e:
        print("sort_by_delay: skip v2ray reorder, cannot decode {}: {}".format(v2ray_path, e))
        return
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return
    by_full = collections.defaultdict(collections.deque)
    by_endpoint = collections.defaultdict(collections.deque)
    for idx, line in enumerate(lines):
        key = uri_key(line)
        if key:
            by_full[key].append(idx)
            by_endpoint[key[:3]].append(idx)
    used, order = set(), []
    for proxy in proxies:
        key = proxy_key(proxy)
        if not key:
            continue
        idx = None
        queue = by_full.get(key)
        if queue:
            idx = queue.popleft()
        if idx is None:
            queue = by_endpoint.get(key[:3])
            while queue and idx is None:
                candidate = queue.popleft()
                if candidate not in used:
                    idx = candidate
        if idx is not None and idx not in used:
            used.add(idx)
            order.append(idx)
    order.extend(i for i in range(len(lines)) if i not in used)
    payload = ("\n".join(lines[i] for i in order) + "\n").encode("utf-8")
    with open(v2ray_path, "w", encoding="utf8", newline="\n") as f:
        f.write(base64.b64encode(payload).decode("ascii"))
    print("sort_by_delay: reordered {} of {} v2ray lines in {}".format(
        len(used), len(lines), v2ray_path))


def write_output(path, data, proxies):
    data["proxies"] = proxies
    data["proxy-groups"], data["rules"] = build_groups(proxies)
    with open(path, "w", encoding="utf8") as f:
        yaml.dump(data, f, allow_unicode=True, sort_keys=False)
    print("sort_by_delay: wrote {} proxies to {}".format(len(proxies), path))
    reorder_v2ray(path, proxies)


def print_log_tail(log_path, lines=20):
    try:
        with open(log_path, encoding="utf8", errors="replace") as f:
            tail = f.read().strip().splitlines()[-lines:]
    except Exception:
        tail = []
    if tail:
        print("sort_by_delay: mihomo output (last {} lines):".format(len(tail)))
        for line in tail:
            print("  " + line)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "output/clash.yaml"
    data = load_yaml(path)
    proxies = data.get("proxies") or []
    if not proxies:
        print("sort_by_delay: no proxies, writing empty list with groups")
        write_output(path, data, [])
        return
    proxies, dropped = sanitize(proxies)
    if dropped:
        print("sort_by_delay: dropped {} unsafe proxies: {}".format(
            sum(dropped.values()), dict(dropped)))
    if not proxies:
        print("sort_by_delay: all proxies unsafe, writing empty list")
        write_output(path, data, [])
        return
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binname = "clash-linux-amd"
    try:
        from executable import which_bin
        binname = which_bin()[0]
    except Exception:
        pass
    binary = os.path.join(repo_root, "clash", binname)
    if not os.path.exists(binary):
        print("sort_by_delay: mihomo binary not found: {}".format(binary))
        write_output(path, data, trim(proxies))
        return
    os.chmod(binary, 0o755)
    names = [str(p.get("name", "")) for p in proxies]
    config = {
        "mixed-port": 7891,
        "external-controller": API,
        "mode": "Rule",
        "log-level": "silent",
        "proxies": proxies,
        "proxy-groups": [{"name": "select", "type": "select", "proxies": names}],
        "rules": ["MATCH,select"],
    }
    with tempfile.TemporaryDirectory() as tmp:
        cfg_path = os.path.join(tmp, "config.yaml")
        with open(cfg_path, "w", encoding="utf8") as f:
            yaml.dump(config, f, allow_unicode=True)
        log_path = os.path.join(tmp, "mihomo.log")
        with open(log_path, "wb") as log:
            proc = subprocess.Popen(
                [binary, "-d", tmp, "-f", cfg_path],
                stdout=log, stderr=subprocess.STDOUT)
            try:
                ready = False
                for _ in range(50):
                    if proc.poll() is not None:
                        break
                    try:
                        urllib.request.urlopen(
                            "http://" + API + "/version", timeout=1)
                        ready = True
                        break
                    except Exception:
                        time.sleep(0.2)
                if not ready:
                    print("sort_by_delay: mihomo failed to start "
                          "(exit={}), leaving order unchanged".format(
                              proc.poll()))
                    print_log_tail(log_path)
                    write_output(path, data, trim(proxies))
                    return
                with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                    results = list(ex.map(measure, names))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
            if not any(delay is not None for delay, _ in results):
                print_log_tail(log_path)
    delays = [delay for delay, _ in results]
    failures = collections.Counter(
        category for delay, category in results if delay is None)
    measured = [(d, p) for d, p in zip(delays, proxies) if d is not None]
    failed = [p for d, p in zip(delays, proxies) if d is None]
    measured.sort(key=lambda x: x[0])
    print("sort_by_delay: {} measured, {} failed re-test, fastest {}ms, slowest {}ms".format(
        len(measured), len(failed),
        measured[0][0] if measured else -1,
        measured[-1][0] if measured else -1))
    if failures:
        print("sort_by_delay: failure reasons: {}".format(dict(failures)))
    if not measured:
        print("sort_by_delay: no successful measurement, "
              "writing sanitized list in original order")
        write_output(path, data, trim(proxies))
        return
    out = []
    for delay, proxy in measured:
        proxy = dict(proxy)
        proxy["name"] = "[{}ms] {}".format(delay, proxy.get("name", ""))
        out.append(proxy)
    out.extend(failed)
    write_output(path, data, trim(out))


if __name__ == "__main__":
    main()
