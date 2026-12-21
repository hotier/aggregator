#!/usr/bin/env python3
"""Post-process output/clash.yaml: measure each alive proxy's delay with the
bundled mihomo binary, sort fastest first, prefix names with [NNNms], and
keep at most TOP_N proxies. Proxies that fail the re-test go last (they
already passed the main alive check, so they are not dropped outright
unless the TOP_N cap cuts them).

Usage: python subscribe/sort_by_delay.py [output/clash.yaml]
Env: TOP_N (default 100), DELAY_TIMEOUT_MS (default 3000)
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

import yaml

API = "127.0.0.1:9091"
TEST_URL = "https://www.gstatic.com/generate_204"
TOP_N = int(os.getenv("TOP_N", "100"))
TIMEOUT_MS = int(os.getenv("DELAY_TIMEOUT_MS", "3000"))


def measure(name):
    url = "http://{}/proxies/{}/delay?timeout={}&url={}".format(
        API, urllib.parse.quote(name, safe=""), TIMEOUT_MS,
        urllib.parse.quote(TEST_URL, safe=""))
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT_MS / 1000 + 5) as r:
            delay = json.loads(r.read()).get("delay", -1)
        return delay if isinstance(delay, int) and delay > 0 else None
    except Exception:
        return None


def load_yaml(path):
    # aggregator output may contain !<str> tags (quoted numeric passwords)
    class Loader(yaml.SafeLoader):
        pass
    Loader.add_multi_constructor(
        "", lambda loader, suffix, node: loader.construct_scalar(node))
    with open(path, encoding="utf8") as f:
        return yaml.load(f, Loader=Loader) or {}


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "output/clash.yaml"
    data = load_yaml(path)
    proxies = data.get("proxies") or []
    if not proxies:
        print("sort_by_delay: no proxies, nothing to do")
        return

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = os.path.join(repo_root, "clash", "clash-linux-amd")
    if not os.path.exists(binary):
        print("sort_by_delay: mihomo binary not found, leaving file unchanged")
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
        proc = subprocess.Popen(
            [binary, "-d", tmp, "-f", cfg_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                try:
                    urllib.request.urlopen("http://" + API + "/version", timeout=1)
                    break
                except Exception:
                    time.sleep(0.2)
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                delays = list(ex.map(measure, names))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    measured = [(d, p) for d, p in zip(delays, proxies) if d is not None]
    failed = [p for d, p in zip(delays, proxies) if d is None]
    measured.sort(key=lambda x: x[0])
    print("sort_by_delay: {} measured, {} failed re-test, fastest {}ms, slowest {}ms".format(
        len(measured), len(failed),
        measured[0][0] if measured else -1,
        measured[-1][0] if measured else -1))
    if not measured:
        print("sort_by_delay: no successful measurement, leaving file unchanged")
        return

    out = []
    for delay, proxy in measured:
        proxy = dict(proxy)
        proxy["name"] = "[{}ms] {}".format(delay, proxy.get("name", ""))
        out.append(proxy)
    out.extend(failed)
    out = out[:TOP_N]
    data["proxies"] = out
    with open(path, "w", encoding="utf8") as f:
        yaml.dump(data, f, allow_unicode=True, sort_keys=False)
    print("sort_by_delay: wrote {} proxies to {}".format(len(out), path))


if __name__ == "__main__":
    main()
