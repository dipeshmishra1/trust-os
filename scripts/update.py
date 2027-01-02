#!/usr/bin/env python3
import argparse
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from zipfile import ZipFile

MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
PRESERVED_ROOTS = {".env", ".git", "watch", "exports"}
PRESERVED_PATHS = {"frontend/public/downloads"}


def download_archive(url: str, destination: Path) -> None:
    if urlparse(url).scheme != "https":
        raise ValueError("update archive must be downloaded over HTTPS")

    request = Request(url, headers={"User-Agent": "TRUST-OS-Updater"})
    total = 0
    with urlopen(request, timeout=300) as response, destination.open("wb") as output:
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_ARCHIVE_BYTES:
            raise ValueError("update archive exceeds the download size limit")
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise ValueError("update archive exceeds the download size limit")
            output.write(chunk)


def install_archive(archive_path: Path, root: Path) -> int:
    root = root.resolve()
    written = 0
    with ZipFile(archive_path) as archive:
        if archive.testzip() is not None:
            raise ValueError("update archive failed its CRC check")
        members = archive.infolist()
        if sum(item.file_size for item in members) > MAX_ARCHIVE_BYTES:
            raise ValueError("update archive expands beyond the size limit")
        roots = {
            PurePosixPath(item.filename).parts[0]
            for item in members
            if PurePosixPath(item.filename).parts
        }
        if len(roots) != 1:
            raise ValueError("update archive must contain exactly one root directory")
        archive_root = roots.pop()
        if not any(item.filename == f"{archive_root}/docker-compose.yml" for item in members):
            raise ValueError("update archive does not contain a TRUST OS installation")

        planned = []
        for item in members:
            archive_pathname = PurePosixPath(item.filename)
            if archive_pathname.is_absolute() or ".." in archive_pathname.parts:
                raise ValueError("update archive contains an unsafe path")
            if not archive_pathname.parts or archive_pathname.parts[0] != archive_root:
                raise ValueError("update archive contains an unexpected root path")
            relative = Path(*archive_pathname.parts[1:])
            if not relative.parts:
                continue
            relative_posix = relative.as_posix()
            if relative.parts[0] in PRESERVED_ROOTS or any(
                relative_posix == path or relative_posix.startswith(f"{path}/")
                for path in PRESERVED_PATHS
            ):
                continue
            destination = (root / relative).resolve()
            if os.path.commonpath((str(root), str(destination))) != str(root):
                raise ValueError("update archive contains a path outside the installation")

            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError("update archive contains a symbolic link")
            planned.append((item, destination, mode))

        for item, destination, mode in planned:
            if item.is_dir():
                destination.mkdir(parents=True, exist_ok=True)
                continue

            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(item) as source, destination.open("wb") as output:
                shutil.copyfileobj(source, output)
            os.chmod(destination, mode & 0o777 if mode else 0o644)
            written += 1

    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Update a ZIP-installed TRUST OS deployment")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--url", required=True)
    args = parser.parse_args()
    args.root = args.root.resolve()

    with tempfile.TemporaryDirectory(prefix="trust-os-update-") as directory:
        archive_path = Path(directory) / "trust-os-source.zip"
        download_archive(args.url, archive_path)
        written = install_archive(archive_path, args.root)

    print(f"Downloaded and applied {written} TRUST OS source files.")


if __name__ == "__main__":
    main()
