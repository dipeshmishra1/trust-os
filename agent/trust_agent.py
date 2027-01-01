import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from urllib.request import Request, urlopen


def post(base_url: str, path: str, payload: dict, api_token: str = ""):
    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    request = Request(
        base_url + path,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    with urlopen(request, timeout=5) as response:
        return json.loads(response.read())


def file_digest(path: Path):
    if not path.is_file():
        return ""
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def collect_file_hashes(watch: Path):
    files = {}
    for path in watch.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            files[str(path)] = file_digest(path)
        except FileNotFoundError:
            continue
    return files


def classify_changes(previous: dict, current: dict):
    old_paths = previous.keys()
    new_paths = current.keys()
    return {
        "created": sorted(new_paths - old_paths),
        "modified": sorted(
            path for path in old_paths & new_paths
            if previous[path] != current[path]
        ),
        "deleted": sorted(old_paths - new_paths),
    }


def main():
    parser = argparse.ArgumentParser(description="TRUST OS Linux endpoint agent")
    parser.add_argument("--device", default=os.uname().nodename)
    parser.add_argument("--watch", default="./demo-data")
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--api-token", default=os.getenv("TRUST_OS_AGENT_TOKEN", ""))
    parser.add_argument("--simulate-ransomware", action="store_true")
    args = parser.parse_args()

    watch = Path(args.watch)
    watch.mkdir(parents=True, exist_ok=True)
    post(args.api, "/api/devices/enroll", {
        "id": args.device,
        "name": f"{args.device} Linux endpoint",
        "platform": "linux",
    }, args.api_token)

    previous = {}
    initialized = False
    last_heartbeat = time.monotonic()
    print(f"TRUST OS agent enrolled: {args.device}")
    print(f"Watching: {watch.resolve()}")

    if args.simulate_ransomware:
        post(args.api, "/api/events", {
            "device_id": args.device,
            "kind": "ransomware_behavior",
            "severity": "critical",
            "title": "Rapid mass file-change simulation detected",
            "detail": "Synthetic lab event. No real malware or real endpoint damage was used.",
            "evidence": {"changed_files": 42, "window_seconds": 10, "source": "simulation"},
        }, args.api_token)
        print("Submitted safe ransomware-behavior simulation")

    while True:
        if time.monotonic() - last_heartbeat >= 30:
            post(args.api, "/api/devices/heartbeat", {
                "id": args.device,
            }, args.api_token)
            last_heartbeat = time.monotonic()

        current = collect_file_hashes(watch)
        if initialized:
            changes = classify_changes(previous, current)
            changed_count = sum(len(paths) for paths in changes.values())
        else:
            changes = {"created": [], "modified": [], "deleted": []}
            changed_count = 0
            initialized = True

        if changed_count >= 5:
            post(args.api, "/api/events", {
                "device_id": args.device,
                "kind": "bulk_file_change",
                "severity": "high",
                "title": "Suspicious rapid file activity",
                "detail": f"{changed_count} files created, modified, or deleted during one scan interval.",
                "evidence": {
                    "created_count": len(changes["created"]),
                    "modified_count": len(changes["modified"]),
                    "deleted_count": len(changes["deleted"]),
                    "created": changes["created"][:20],
                    "modified": changes["modified"][:20],
                    "deleted": changes["deleted"][:20],
                },
            }, args.api_token)
        previous = current
        time.sleep(5)


if __name__ == "__main__":
    main()
