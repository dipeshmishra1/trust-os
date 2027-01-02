#!/usr/bin/env python3
import argparse
import io
import os
from pathlib import Path
import tarfile
from urllib.request import Request, urlopen
from datetime import datetime, timezone


def read_admin_token(env_file: Path) -> str:
    for line in env_file.read_text().splitlines():
        if line.startswith("TRUST_OS_ADMIN_TOKEN="):
            token = line.split("=", 1)[1].strip()
            if len(token) >= 32 and not token.startswith("replace-with"):
                return token
    raise SystemExit("A configured TRUST_OS_ADMIN_TOKEN was not found in .env.")


def main():
    parser = argparse.ArgumentParser(description="Download an authenticated TRUST OS backup")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--url", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("exports"))
    args = parser.parse_args()

    token = read_admin_token(args.env_file)
    request = Request(
        args.url,
        headers={"Authorization": f"Bearer {token}"},
        method="POST",
    )
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(args.output_dir, 0o700)
    filename = f"trust-os-backup-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.tar.gz"
    destination = args.output_dir / filename
    temporary = destination.with_suffix(".partial")
    try:
        with urlopen(request, timeout=300) as response:
            with temporary.open("wb") as backup:
                while chunk := response.read(1024 * 1024):
                    backup.write(chunk)
        with tarfile.open(temporary, "r:gz") as archive:
            names = archive.getnames()
            if "data/trust-os.db" not in names:
                raise ValueError("backup archive is missing the database")
            for member in archive.getmembers():
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError("backup archive contains an unsafe path")
                if member.issym() or member.islnk():
                    raise ValueError("backup archive contains a link")
        os.chmod(temporary, 0o600)
        temporary.replace(destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    print(f"Created backup: {destination}")


if __name__ == "__main__":
    main()
