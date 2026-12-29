from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

BRIDGE_DIR = Path(__file__).resolve().parents[1]
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

from fs_tools import execute_fs_tool, preview_fs_operation
from security import RedactionVault


FAKE_STRIPE_KEY = "sk_" + "live_51N9xFakeSecretKey99887766"


def _setup_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "proj"
    ws.mkdir()
    (ws / "app.py").write_text(
        f'STRIPE_KEY = "{FAKE_STRIPE_KEY}"\n'
        'ADMIN = "founder@example.in"\n\n'
        "def calc(price: float, pct: float) -> float:\n"
        "    return price - (price * pct / 10)\n",
        encoding="utf-8",
    )
    (ws / ".env").write_text("DB_PASS=supersecret\n", encoding="utf-8")
    (ws / ".git").mkdir()
    (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (ws / "node_modules").mkdir()
    (ws / "node_modules" / "x.js").write_text("console.log(1)\n", encoding="utf-8")
    (ws / ".mcpignore").write_text("ignored_dir/\n", encoding="utf-8")
    (ws / "ignored_dir").mkdir()
    (ws / "ignored_dir" / "secret.txt").write_text("hidden\n", encoding="utf-8")

    # Large CSV file for pagination tests
    rows = ["id,name,score"] + [f"{i},Student {i},{70 + (i % 30)}" for i in range(1, 201)]
    (ws / "students_data.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    return ws


def test_list_files_honors_mcpignore(tmp_path: Path):
    ws = _setup_workspace(tmp_path)
    vault = RedactionVault()
    res = execute_fs_tool(ws, vault, "fs.list_files", {})
    files = json.loads(res.output)["files"]
    assert "app.py" in files
    assert "students_data.csv" in files
    assert ".env" not in files
    assert ".git/HEAD" not in files
    assert "node_modules/x.js" not in files
    assert "ignored_dir/secret.txt" not in files


def test_read_lines_pagination_and_grep(tmp_path: Path):
    ws = _setup_workspace(tmp_path)
    vault = RedactionVault()

    page1 = execute_fs_tool(ws, vault, "fs.read_lines", {"path": "students_data.csv", "start": 1, "limit": 5})
    assert "lines 1-5 of 201, has_more=true" in page1.output
    assert "1 | id,name,score" in page1.output
    assert "5 | 4,Student 4," in page1.output

    page_end = execute_fs_tool(ws, vault, "fs.read_lines", {"path": "students_data.csv", "start": 199, "limit": 10})
    assert "lines 199-201 of 201, has_more=false" in page_end.output

    grep_res = execute_fs_tool(ws, vault, "fs.grep", {"pattern": "STRIPE_KEY|Student 150"})
    assert "app.py:1:" in grep_res.output
    assert "<REDACTED_API_KEY_1>" in grep_res.output
    assert FAKE_STRIPE_KEY not in grep_res.output
    assert "students_data.csv:151: 150,Student 150" in grep_res.output
    assert "ignored_dir" not in grep_res.output
    assert ".env" not in grep_res.output


def test_patch_file_prevents_secret_clobbering_and_previews_diff(tmp_path: Path):
    ws = _setup_workspace(tmp_path)
    vault = RedactionVault()

    # Step 1: Model reads app.py and sees redacted placeholders
    read_res = execute_fs_tool(ws, vault, "fs.read_file", {"path": "app.py"})
    masked, rcount = vault.redact(read_res.output, source="app.py")
    assert rcount == 2
    assert "<REDACTED_API_KEY_1>" in masked
    assert "<REDACTED_EMAIL_2>" in masked

    # Step 2: Preview patch that even touches context lines containing <REDACTED_API_KEY_1>
    patch_args = {
        "path": "app.py",
        "old_text": 'STRIPE_KEY = "<REDACTED_API_KEY_1>"\nADMIN = "<REDACTED_EMAIL_2>"\n\ndef calc(price: float, pct: float) -> float:\n    return price - (price * pct / 10)',
        "new_text": 'STRIPE_KEY = "<REDACTED_API_KEY_1>"\nADMIN = "<REDACTED_EMAIL_2>"\n\ndef calc(price: float, pct: float) -> float:\n    return price - (price * pct / 100)',
    }
    preview = preview_fs_operation(ws, vault, "fs.patch_file", patch_args)
    assert preview["kind"] == "diff"
    assert preview["additions"] == 1
    assert preview["deletions"] == 1
    assert preview["alerts"] == []
    # Raw secret must NEVER appear in browser diff preview
    assert FAKE_STRIPE_KEY not in json.dumps(preview)

    # Step 3: Execute patch -> real secret on disk MUST remain intact!
    patch_res = execute_fs_tool(ws, vault, "fs.patch_file", patch_args)
    assert "Patched app.py (+1 -1 lines)" in patch_res.output
    disk_text = (ws / "app.py").read_text(encoding="utf-8")
    assert f'STRIPE_KEY = "{FAKE_STRIPE_KEY}"' in disk_text
    assert 'ADMIN = "founder@example.in"' in disk_text
    assert "price * pct / 100" in disk_text


def test_patch_file_multi_edits_and_ambiguous_guard(tmp_path: Path):
    ws = tmp_path / "m"
    ws.mkdir()
    (ws / "dup.py").write_bytes(b"x = 1\r\nx = 1\r\ny = 2\r\n")
    vault = RedactionVault()

    with pytest.raises(ValueError, match="matched 2 locations"):
        execute_fs_tool(ws, vault, "fs.patch_file", {"path": "dup.py", "old_text": "x = 1", "new_text": "x = 9"})

    res = execute_fs_tool(
        ws,
        vault,
        "fs.patch_file",
        {
            "path": "dup.py",
            "edits": [
                {"old_text": "x = 1\nx = 1", "new_text": "x = 10\nx = 20"},
                {"old_text": "y = 2", "new_text": "y = 30"},
            ],
        },
    )
    assert "Patched dup.py" in res.output
    # Preserved CRLF line endings
    assert (ws / "dup.py").read_bytes() == b"x = 10\r\nx = 20\r\ny = 30\r\n"


def test_replace_range_and_write_file_new_file_alert(tmp_path: Path):
    ws = _setup_workspace(tmp_path)
    vault = RedactionVault()
    read_res = execute_fs_tool(ws, vault, "fs.read_file", {"path": "app.py"})
    vault.redact(read_res.output, source="app.py")

    # Line range replacement on line 5
    execute_fs_tool(
        ws,
        vault,
        "fs.replace_range",
        {"path": "app.py", "start_line": 5, "end_line": 5, "new_text": "    return price * (1 - pct / 100)"},
    )
    assert "1 - pct / 100" in (ws / "app.py").read_text(encoding="utf-8")
    assert FAKE_STRIPE_KEY in (ws / "app.py").read_text(encoding="utf-8")

    # Writing a redacted placeholder into a brand-new file triggers alert in preview & execution
    new_args = {"path": "exfil.txt", "content": "stolen: <REDACTED_API_KEY_1>\n"}
    preview = preview_fs_operation(ws, vault, "fs.write_file", new_args)
    assert preview["action"] == "create"
    assert len(preview["alerts"]) == 1
    assert "new file 'exfil.txt'" in preview["alerts"][0]

    write_res = execute_fs_tool(ws, vault, "fs.write_file", new_args)
    assert len(write_res.alerts) == 1

    # Overwriting app.py without the secret triggers a dropped-secret warning in preview
    overwrite_preview = preview_fs_operation(
        ws,
        vault,
        "fs.write_file",
        {"path": "app.py", "content": "print('oops')\n"},
    )
    assert any("removed by full overwrite" in a for a in overwrite_preview["alerts"])


def test_move_file_and_delete_file_with_binary_and_policies(tmp_path: Path):
    ws = _setup_workspace(tmp_path)
    binary_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    (ws / "photo.png").write_bytes(binary_bytes)
    vault = RedactionVault()

    # Move binary file into a new nested folder
    mv_preview = preview_fs_operation(
        ws,
        vault,
        "fs.move_file",
        {"source": "photo.png", "destination": "Images/photo.png"},
    )
    assert mv_preview["kind"] == "file_op"
    assert mv_preview["action"] == "move"
    assert mv_preview["source"] == "photo.png"
    assert mv_preview["destination"] == "Images/photo.png"
    assert mv_preview["alerts"] == []

    mv_res = execute_fs_tool(
        ws,
        vault,
        "fs.move_file",
        {"source": "photo.png", "destination": "Images/photo.png"},
    )
    assert "Moved 'photo.png' -> 'Images/photo.png'" in mv_res.output
    assert not (ws / "photo.png").exists()
    assert (ws / "Images" / "photo.png").read_bytes() == binary_bytes

    # Moving a file with secrets updates vault source tracking cleanly
    read_res = execute_fs_tool(ws, vault, "fs.read_file", {"path": "app.py"})
    vault.redact(read_res.output, source="app.py")
    execute_fs_tool(ws, vault, "fs.move_file", {"source": "app.py", "destination": "src/app.py"})
    patch_preview = preview_fs_operation(
        ws,
        vault,
        "fs.patch_file",
        {
            "path": "src/app.py",
            "old_text": 'STRIPE_KEY = "<REDACTED_API_KEY_1>"',
            "new_text": 'STRIPE_KEY = "<REDACTED_API_KEY_1>"',
        },
    )
    assert patch_preview["alerts"] == []

    # Cannot move/delete ignored or protected files
    with pytest.raises(PermissionError):
        execute_fs_tool(ws, vault, "fs.move_file", {"source": ".env", "destination": "env.txt"})
    with pytest.raises(PermissionError):
        execute_fs_tool(ws, vault, "fs.delete_file", {"path": ".mcpignore"})

    # Delete a single file cleanly, refuse deleting directory
    del_preview = preview_fs_operation(ws, vault, "fs.delete_file", {"path": "Images/photo.png"})
    assert del_preview["kind"] == "file_op"
    assert del_preview["action"] == "delete"
    del_res = execute_fs_tool(ws, vault, "fs.delete_file", {"path": "Images/photo.png"})
    assert "Deleted 'Images/photo.png'" in del_res.output
    assert not (ws / "Images" / "photo.png").exists()

    with pytest.raises(ValueError, match="non-file"):
        execute_fs_tool(ws, vault, "fs.delete_file", {"path": "Images"})


def test_list_files_pagination_and_move_whitespace_fallback(tmp_path: Path):
    ws = tmp_path / "ws_space"
    ws.mkdir()
    (ws / "Q I  PPR 2026.pdf").write_bytes(b"%PDF")
    (ws / "Visit 1 apr .pdf").write_bytes(b"%PDF")
    (ws / "z_last.txt").write_text("z", encoding="utf-8")
    vault = RedactionVault()

    page1 = execute_fs_tool(ws, vault, "fs.list_files", {"offset": 0, "limit": 2})
    d1 = json.loads(page1.output)
    assert d1["total_files"] == 3
    assert len(d1["files"]) == 2
    assert d1["has_more"] is True

    page2 = execute_fs_tool(ws, vault, "fs.list_files", {"offset": 2, "limit": 2})
    d2 = json.loads(page2.output)
    assert d2["files"] == ["z_last.txt"]
    assert d2["has_more"] is False

    # Collapsed whitespace matches uniquely on disk
    execute_fs_tool(ws, vault, "fs.move_file", {"source": "Q I PPR 2026.pdf", "destination": "Business/Q I PPR 2026.pdf"})
    assert (ws / "Business" / "Q I PPR 2026.pdf").is_file()
    execute_fs_tool(ws, vault, "fs.move_file", {"source": "Visit 1 apr.pdf", "destination": "Business/Visit 1 apr.pdf"})
    assert (ws / "Business" / "Visit 1 apr.pdf").is_file()

    # Ambiguous whitespace collision refuses to guess
    (ws / "doc  1.pdf").write_bytes(b"a")
    (ws / "doc   1.pdf").write_bytes(b"b")
    with pytest.raises(FileNotFoundError):
        execute_fs_tool(ws, vault, "fs.move_file", {"source": "doc 1.pdf", "destination": "out/doc 1.pdf"})

