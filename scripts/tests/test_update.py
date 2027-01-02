import stat
from pathlib import Path
from zipfile import ZipFile, ZipInfo

import pytest

from scripts.update import install_archive


def write_zip_file(archive, name, content, mode=0o644):
    info = ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(info, content)


@pytest.mark.parametrize("archive_root", ["trust-os", "trust-os-main"])
def test_install_archive_updates_code_and_preserves_local_state(tmp_path, archive_root):
    archive_path = tmp_path / "source.zip"
    install_root = tmp_path / "install"
    install_root.mkdir()
    (install_root / ".env").write_text("admin-token=local")
    (install_root / "watch").mkdir()
    (install_root / "watch/keep.txt").write_text("customer data")
    (install_root / "exports").mkdir()
    (install_root / "exports/backup.tar.gz").write_text("backup data")

    with ZipFile(archive_path, "w") as archive:
        write_zip_file(archive, f"{archive_root}/docker-compose.yml", "updated")
        write_zip_file(archive, f"{archive_root}/.env", "must not replace")
        write_zip_file(archive, f"{archive_root}/watch/keep.txt", "must not replace")
        write_zip_file(archive, f"{archive_root}/exports/backup.tar.gz", "must not replace")
        write_zip_file(archive, f"{archive_root}/scripts/install.sh", "echo install", 0o755)

    written = install_archive(archive_path, install_root)

    assert written == 2
    assert (install_root / "docker-compose.yml").read_text() == "updated"
    assert (install_root / ".env").read_text() == "admin-token=local"
    assert (install_root / "watch/keep.txt").read_text() == "customer data"
    assert (install_root / "exports/backup.tar.gz").read_text() == "backup data"
    assert (install_root / "scripts/install.sh").stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("unsafe_name", ["trust-os/../outside", "../outside"])
def test_install_archive_rejects_unsafe_paths_before_writing(tmp_path, unsafe_name):
    archive_path = tmp_path / "source.zip"
    install_root = tmp_path / "install"
    install_root.mkdir()
    (install_root / "docker-compose.yml").write_text("existing")

    with ZipFile(archive_path, "w") as archive:
        write_zip_file(archive, "trust-os/docker-compose.yml", "malicious update")
        write_zip_file(archive, unsafe_name, "outside")

    with pytest.raises(ValueError, match="unsafe path|unexpected root|exactly one root"):
        install_archive(archive_path, install_root)

    assert (install_root / "docker-compose.yml").read_text() == "existing"
    assert not (tmp_path / "outside").exists()


def test_install_archive_rejects_symbolic_links_before_writing(tmp_path):
    archive_path = tmp_path / "source.zip"
    install_root = tmp_path / "install"
    install_root.mkdir()

    with ZipFile(archive_path, "w") as archive:
        write_zip_file(archive, "trust-os/docker-compose.yml", "malicious update")
        link = ZipInfo("trust-os/scripts/linked")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, "../../outside")

    with pytest.raises(ValueError, match="symbolic link"):
        install_archive(archive_path, install_root)

    assert not (install_root / "docker-compose.yml").exists()
