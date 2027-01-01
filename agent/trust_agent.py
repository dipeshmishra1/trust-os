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
    return hashlib.sha256(path.read_bytes()).hexdigest()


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

        changed = []
        for path in watch.rglob("*"):
            if not path.is_file():
                continue
            digest = file_digest(path)
            old = previous.get(str(path))
            if old is not None and old != digest:
                changed.append(str(path))
            previous[str(path)] = digest
        if len(changed) >= 5:
            post(args.api, "/api/events", {
                "device_id": args.device,
                "kind": "bulk_file_change",
                "severity": "high",
                "title": "Suspicious rapid file-change pattern",
                "detail": f"{len(changed)} files changed during one scan interval.",
                "evidence": {"files": changed[:20]},
            }, args.api_token)
            previous = {path: file_digest(Path(path)) for path in previous}
        time.sleep(5)


if __name__ == "__main__":
    main()
