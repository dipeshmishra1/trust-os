from pathlib import Path

from agent.trust_agent import classify_changes, collect_file_hashes, file_digest


def test_classifies_created_modified_and_deleted_paths():
    changes = classify_changes(
        {"modified.txt": "old", "deleted.txt": "gone", "same.txt": "same"},
        {"modified.txt": "new", "created.txt": "new", "same.txt": "same"},
    )
    assert changes == {
        "created": ["created.txt"],
        "modified": ["modified.txt"],
        "deleted": ["deleted.txt"],
    }


def test_file_hashing_streams_content_and_ignores_symlinks(tmp_path):
    watch = tmp_path / "watch"
    watch.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("outside")
    (watch / "file.txt").write_text("inside")
    (watch / "linked.txt").symlink_to(target)

    snapshot = collect_file_hashes(watch)
    assert snapshot == {str(watch / "file.txt"): file_digest(watch / "file.txt")}
    assert str(watch / "linked.txt") not in snapshot
