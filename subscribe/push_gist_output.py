#!/usr/bin/env python3
"""Push the locally generated (delay-sorted) outputs back to the configured GitHub Gist.

process.py already pushes the freshly converted files to the Gist. sort_by_delay.py then
re-sorts the local copies (output/clash.yaml, output/v2ray.txt) by measured latency, and
this script overwrites those files in the same Gist so subscribers get the sorted order.
"""
import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.github.com/gists"


def fail(message):
    print("push_gist_output: " + message, file=sys.stderr)
    sys.exit(1)


def main():
    config_path = sys.argv[1] if len(sys.argv) > 1 else "subscribe/config.json"
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)

    storage = config.get("storage") or {}
    items = storage.get("items") or {}
    token = (storage.get("token") or os.environ.get("PUSH_TOKEN", "")).strip()
    if not token:
        fail("PUSH_TOKEN is empty; cannot update Gist")
    basedir = os.path.abspath(os.environ.get("LOCAL_BASEDIR", "output"))

    files, gist_ids = {}, set()
    for key, item in items.items():
        if not isinstance(item, dict):
            continue
        local = (item.get("local") or "").strip()
        filename = (item.get("filename") or "").strip()
        if not local or not filename:
            continue
        path = os.path.join(basedir, local)
        if not os.path.exists(path):
            fail("local output not found: {}".format(path))
        with open(path, encoding="utf-8") as f:
            files[filename] = {"content": f.read()}
        gist_ids.add(item.get("gist_id", ""))

    if not files:
        fail("no storage items with both 'local' and 'filename' configured")
    if len(gist_ids) != 1 or not next(iter(gist_ids)).strip():
        fail("storage items with 'local' must share one non-empty gist_id, got: {}".format(sorted(gist_ids)))
    gist_id = next(iter(gist_ids)).strip()

    request = urllib.request.Request(
        "{}/{}".format(API, gist_id),
        data=json.dumps({"files": files}).encode("utf-8"),
        method="PATCH",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "aggregator-push-gist-output",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            updated = json.loads(response.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        fail("PATCH gist {} failed: HTTP {} {}".format(gist_id, e.code, body[:300]))
    except Exception as e:
        fail("PATCH gist {} failed: {}".format(gist_id, e))

    remote = updated.get("files") or {}
    for filename in sorted(files):
        info = remote.get(filename) or {}
        print("push_gist_output: {} updated ({} bytes)".format(filename, info.get("size", "?")))
    print("push_gist_output: gist {} updated successfully".format(gist_id))


if __name__ == "__main__":
    main()
