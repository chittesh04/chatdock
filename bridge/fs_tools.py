from __future__ import annotations

import difflib
import fnmatch
import json
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from security import IgnorePolicy, RedactionVault, resolve_safe_path

FS_TOOLS: list[dict[str, Any]] = [
    {
        "name": "fs.list_files",
        "server": "fs",
        "category": "Coding",
        "description": "List files inside the sandboxed workspace (honoring .mcpignore). Supports optional subdir, glob pattern, offset, and limit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Optional subdirectory relative to workspace (default '.')"},
                "pattern": {"type": "string", "description": "Optional filename/path glob filter, e.g. '*.py'"},
                "offset": {"type": "integer", "description": "Optional 0-indexed start offset for pagination"},
                "limit": {"type": "integer", "description": "Optional max entries to return"},
            },
            "required": [],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "fs.read_file",
        "server": "fs",
        "category": "Coding",
        "description": "Read UTF-8 text contents of a workspace file (truncated if very large; use fs.read_lines for big files).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "fs.read_lines",
        "server": "fs",
        "category": "Coding",
        "description": "Paginate a file by 1-indexed line range (ideal for large files or CSVs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start": {"type": "integer", "description": "1-indexed start line (default 1)"},
                "limit": {"type": "integer", "description": "Max lines to return (default 100, max 500)"},
            },
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "fs.grep",
        "server": "fs",
        "category": "Coding",
        "description": "Search workspace files for a regex or literal pattern (honoring .mcpignore).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Regex pattern (or literal text when fixed_strings=true)"},
                "path": {"type": "string", "description": "Optional file or subdirectory (default '.')"},
                "glob": {"type": "string", "description": "Optional file glob filter, e.g. '*.py' or '*.csv'"},
                "case_sensitive": {"type": "boolean", "description": "Default true"},
                "fixed_strings": {"type": "boolean", "description": "Treat pattern as literal substring (default false)"},
                "max_results": {"type": "integer", "description": "Max matching lines (default 50, max 200)"},
            },
            "required": ["pattern"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "fs.patch_file",
        "server": "fs",
        "category": "Coding",
        "description": "Apply targeted search-and-replace edit(s) to an existing file without rewriting the whole file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "old_text": {"type": "string", "description": "Exact text block to replace (for single edit)"},
                "new_text": {"type": "string", "description": "Replacement text (for single edit)"},
                "edits": {
                    "type": "array",
                    "description": "List of {old_text, new_text} blocks applied sequentially",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
                "replace_all": {"type": "boolean", "description": "Replace all occurrences of old_text (default false)"},
            },
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "fs.replace_range",
        "server": "fs",
        "category": "Coding",
        "description": "Replace an inclusive 1-indexed line range [start_line..end_line] in an existing file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "description": "1-indexed first line to replace"},
                "end_line": {"type": "integer", "description": "1-indexed last line to replace (or start_line - 1 to insert)"},
                "new_text": {"type": "string", "description": "Replacement lines"},
            },
            "required": ["path", "start_line", "end_line", "new_text"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "fs.write_file",
        "server": "fs",
        "category": "Coding",
        "description": "Create a new file or overwrite an entire existing file in the workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "fs.move_file",
        "server": "fs",
        "category": "Coding",
        "description": "Move or rename a file or folder inside the workspace (supports binary files and creates parent folders).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Existing relative path to move"},
                "destination": {"type": "string", "description": "Target relative path inside workspace"},
                "overwrite": {"type": "boolean", "description": "Allow replacing an existing destination file (default false)"},
            },
            "required": ["source", "destination"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "fs.delete_file",
        "server": "fs",
        "category": "Coding",
        "description": "Delete a single file inside the workspace (cannot delete directories).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path to delete"},
            },
            "required": ["path"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
]


@dataclass
class FsExecutionResult:
    output: str
    already_redacted: bool = False
    redacted_count: int = 0
    rehydrated_count: int = 0
    alerts: list[str] = field(default_factory=list)
    source: str | None = None


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _read_text_with_eol(path: Path) -> tuple[str, str]:
    raw_bytes = path.read_bytes()
    if _is_binary_bytes(raw_bytes[:8192]):
        raise ValueError(f"Cannot read binary file as UTF-8 text: {path.name}")
    text = raw_bytes.decode("utf-8")
    eol = "\r\n" if "\r\n" in text else "\n"
    normalized = text.replace("\r\n", "\n")
    return normalized, eol


def _restore_eol(normalized_text: str, eol: str) -> str:
    if eol == "\r\n":
        return normalized_text.replace("\n", "\r\n")
    return normalized_text


def _find_match_lines(text: str, needle: str) -> list[int]:
    lines: list[int] = []
    start = 0
    while True:
        idx = text.find(needle, start)
        if idx == -1:
            break
        line_no = text.count("\n", 0, idx) + 1
        lines.append(line_no)
        start = idx + max(1, len(needle))
    return lines


def _iter_workspace_files(workspace: Path, root: Path, policy: IgnorePolicy) -> list[Path]:
    files: list[Path] = []
    if root.is_file():
        rel = root.relative_to(workspace).as_posix()
        if not policy.is_ignored(rel, is_dir=False):
            files.append(root)
        return files

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            d_path = current / d
            if d_path.is_symlink():
                continue
            rel_d = d_path.relative_to(workspace).as_posix()
            if not policy.is_ignored(rel_d, is_dir=True):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            f_path = current / fn
            if f_path.is_symlink():
                resolved = f_path.resolve()
                if not resolved.is_relative_to(workspace):
                    continue
                rel_res = resolved.relative_to(workspace).as_posix()
                if policy.is_ignored(rel_res, is_dir=resolved.is_dir()):
                    continue
            rel_f = f_path.relative_to(workspace).as_posix()
            if not policy.is_ignored(rel_f, is_dir=False):
                files.append(f_path)
    return files


def _compute_patch_result(
    workspace: Path,
    vault: RedactionVault,
    args: dict[str, Any],
    policy: IgnorePolicy,
) -> tuple[Path, str, str, str, str, int, list[str]]:
    """Compute patched content without writing to disk.

    Returns (target_path, rel_posix, before_norm, after_norm, eol, rehydrated_count, alerts).
    """
    rel_path = args.get("path")
    target = resolve_safe_path(workspace, rel_path, policy, for_write=True)
    rel_posix = target.relative_to(workspace).as_posix()
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {rel_path}")

    raw_edits = args.get("edits")
    replace_all = bool(args.get("replace_all", False))
    edits_list: list[dict[str, str]] = []
    if isinstance(raw_edits, list) and raw_edits:
        for item in raw_edits:
            if not isinstance(item, dict) or not isinstance(item.get("old_text"), str) or not isinstance(item.get("new_text"), str):
                raise ValueError("Each entry in edits must have string 'old_text' and 'new_text'.")
            edits_list.append({"old_text": item["old_text"], "new_text": item["new_text"]})
    elif isinstance(args.get("old_text"), str) and isinstance(args.get("new_text"), str):
        edits_list.append({"old_text": args["old_text"], "new_text": args["new_text"]})
    else:
        raise ValueError("Provide either ('old_text' and 'new_text') or a non-empty 'edits' array.")

    before_norm, eol = _read_text_with_eol(target)
    working = before_norm
    total_rehydrated = 0
    alerts: list[str] = []

    for idx, edit in enumerate(edits_list, start=1):
        old_raw = edit["old_text"].replace("\r\n", "\n")
        new_raw = edit["new_text"].replace("\r\n", "\n")
        if not old_raw:
            raise ValueError(f"Edit #{idx}: 'old_text' must not be empty.")

        old_hyd = vault.rehydrate(old_raw, target_path=rel_posix, is_new_file=False)
        new_hyd = vault.rehydrate(new_raw, target_path=rel_posix, is_new_file=False)
        total_rehydrated += new_hyd.restored_count
        for msg in new_hyd.alerts:
            if msg not in alerts:
                alerts.append(msg)
        for ph in old_hyd.unknown_placeholders:
            msg = f"Unknown redaction placeholder {ph} in old_text."
            if msg not in alerts:
                alerts.append(msg)

        needle = old_hyd.text
        replacement = new_hyd.text
        match_lines = _find_match_lines(working, needle)
        if not match_lines:
            raise ValueError(
                f"Edit #{idx}: old_text not found in '{rel_posix}'. Check exact indentation or use fs.read_lines."
            )
        if len(match_lines) > 1 and not replace_all:
            lines_preview = ", ".join(str(n) for n in match_lines[:8])
            raise ValueError(
                f"Edit #{idx}: old_text matched {len(match_lines)} locations in '{rel_posix}' (lines {lines_preview}). "
                f"Provide more surrounding context or set replace_all=true."
            )

        if replace_all:
            working = working.replace(needle, replacement)
        else:
            working = working.replace(needle, replacement, 1)

    return target, rel_posix, before_norm, working, eol, total_rehydrated, alerts


def _compute_replace_range_result(
    workspace: Path,
    vault: RedactionVault,
    args: dict[str, Any],
    policy: IgnorePolicy,
) -> tuple[Path, str, str, str, str, int, list[str]]:
    rel_path = args.get("path")
    target = resolve_safe_path(workspace, rel_path, policy, for_write=True)
    rel_posix = target.relative_to(workspace).as_posix()
    if not target.is_file():
        raise FileNotFoundError(f"File not found: {rel_path}")

    start_line = args.get("start_line")
    end_line = args.get("end_line")
    new_text = args.get("new_text")
    if not isinstance(start_line, int) or isinstance(start_line, bool) or not isinstance(end_line, int) or isinstance(end_line, bool):
        raise ValueError("start_line and end_line must be integers.")
    if not isinstance(new_text, str):
        raise ValueError("new_text must be a string.")

    before_norm, eol = _read_text_with_eol(target)
    lines = before_norm.splitlines(keepends=True)
    total_lines = len(lines)

    if start_line < 1 or start_line > total_lines + 1:
        raise ValueError(f"start_line ({start_line}) out of bounds (1..{total_lines + 1}).")
    if end_line < start_line - 1 or end_line > total_lines:
        raise ValueError(f"end_line ({end_line}) out of bounds ({start_line - 1}..{total_lines}).")

    new_norm = new_text.replace("\r\n", "\n")
    new_hyd = vault.rehydrate(new_norm, target_path=rel_posix, is_new_file=False)

    replacement_str = new_hyd.text
    if replacement_str and end_line < total_lines and not replacement_str.endswith("\n"):
        replacement_str += "\n"
    elif replacement_str and start_line > 1 and end_line == total_lines and not lines[-1].endswith("\n") and before_norm.endswith("\n"):
        replacement_str += "\n"

    # If inserting at EOF after a line lacking a trailing newline, ensure separation
    prefix_lines = lines[: start_line - 1]
    suffix_lines = lines[end_line:]
    if prefix_lines and replacement_str and not prefix_lines[-1].endswith("\n"):
        prefix_lines[-1] = prefix_lines[-1] + "\n"

    after_norm = "".join(prefix_lines) + replacement_str + "".join(suffix_lines)
    return target, rel_posix, before_norm, after_norm, eol, new_hyd.restored_count, new_hyd.alerts


def _compute_write_result(
    workspace: Path,
    vault: RedactionVault,
    args: dict[str, Any],
    policy: IgnorePolicy,
) -> tuple[Path, str, str, str, str, int, list[str], bool]:
    rel_path = args.get("path")
    content = args.get("content")
    if not isinstance(content, str):
        raise ValueError("content must be a string.")
    target = resolve_safe_path(workspace, rel_path, policy, for_write=True)
    rel_posix = target.relative_to(workspace).as_posix()

    is_new_file = not target.exists()
    if is_new_file:
        before_norm = ""
        eol = "\n"
    else:
        if not target.is_file():
            raise ValueError(f"Target exists and is not a file: {rel_path}")
        before_norm, eol = _read_text_with_eol(target)

    content_norm = content.replace("\r\n", "\n")
    hyd = vault.rehydrate(content_norm, target_path=rel_posix, is_new_file=is_new_file)
    return target, rel_posix, before_norm, hyd.text, eol, hyd.restored_count, hyd.alerts, is_new_file


def _build_structured_diff(
    rel_posix: str,
    before_masked: str,
    after_masked: str,
    *,
    is_new_file: bool = False,
    alerts: list[str] | None = None,
) -> dict[str, Any]:
    old_lines = before_masked.splitlines()
    new_lines = after_masked.splitlines()
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    opcodes = list(matcher.get_grouped_opcodes(3))

    hunks: list[dict[str, Any]] = []
    additions = 0
    deletions = 0

    for group in opcodes:
        first_i1, last_i2 = group[0][1], group[-1][2]
        first_j1, last_j2 = group[0][3], group[-1][4]
        hunk_lines: list[dict[str, Any]] = []
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                for offset in range(i2 - i1):
                    hunk_lines.append({
                        "type": "ctx",
                        "old_no": i1 + offset + 1,
                        "new_no": j1 + offset + 1,
                        "text": old_lines[i1 + offset],
                    })
            elif tag in ("replace", "delete"):
                for offset in range(i2 - i1):
                    deletions += 1
                    hunk_lines.append({
                        "type": "del",
                        "old_no": i1 + offset + 1,
                        "new_no": None,
                        "text": old_lines[i1 + offset],
                    })
            if tag in ("replace", "insert"):
                for offset in range(j2 - j1):
                    additions += 1
                    hunk_lines.append({
                        "type": "add",
                        "old_no": None,
                        "new_no": j1 + offset + 1,
                        "text": new_lines[j1 + offset],
                    })
        hunks.append({
            "old_start": first_i1 + 1,
            "old_count": last_i2 - first_i1,
            "new_start": first_j1 + 1,
            "new_count": last_j2 - first_j1,
            "lines": hunk_lines,
        })

    unified = "\n".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_posix}" if not is_new_file else "/dev/null",
            tofile=f"b/{rel_posix}",
            lineterm="",
        )
    )
    return {
        "kind": "diff",
        "path": rel_posix,
        "action": "create" if is_new_file else "modify",
        "additions": additions,
        "deletions": deletions,
        "has_changes": bool(hunks),
        "hunks": hunks,
        "unified": unified,
        "alerts": list(alerts or []),
    }


def _normalize_filename_spaces(name: str) -> str:
    return re.sub(r"\s+", " ", name).replace(" .", ".").strip()


def _validate_move_args(
    workspace: Path,
    args: dict[str, Any],
    policy: IgnorePolicy,
) -> tuple[Path, Path, str, str, bool]:
    src_rel = args.get("source")
    dst_rel = args.get("destination")
    overwrite = bool(args.get("overwrite", False))

    src = resolve_safe_path(workspace, src_rel, policy, for_write=True)
    if not src.exists() and src.parent.is_dir():
        wanted_norm = _normalize_filename_spaces(src.name)
        matches: list[Path] = []
        for sibling in src.parent.iterdir():
            if _normalize_filename_spaces(sibling.name) == wanted_norm:
                try:
                    rel_sib = sibling.relative_to(workspace).as_posix()
                    matches.append(resolve_safe_path(workspace, rel_sib, policy, for_write=True))
                except (PermissionError, ValueError):
                    continue
        if len(matches) == 1:
            src = matches[0]

    dst = resolve_safe_path(workspace, dst_rel, policy, for_write=True)
    src_posix = src.relative_to(workspace).as_posix()
    dst_posix = dst.relative_to(workspace).as_posix()

    if not src.exists():
        raise FileNotFoundError(f"Source not found: {src_rel}")
    if src == dst:
        raise ValueError("Source and destination refer to the same path.")

    if src.is_dir():
        if dst.is_relative_to(src):
            raise ValueError("Cannot move a directory into itself.")
        if dst.exists():
            raise FileExistsError(f"Destination already exists: {dst_rel}")
    else:
        if dst.exists():
            if dst.is_dir():
                raise IsADirectoryError(f"Destination '{dst_rel}' is a directory; provide the full destination file path.")
            if not overwrite:
                raise FileExistsError(f"Destination already exists: {dst_rel}. Set overwrite=true to replace.")

    return src, dst, src_posix, dst_posix, overwrite


def preview_fs_operation(
    workspace: Path,
    vault: RedactionVault,
    tool_name: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Generate a redacted visual diff preview and security alert list for a file mutation."""
    ws = workspace.resolve()
    policy = IgnorePolicy(ws)

    if tool_name == "fs.move_file":
        src, dst, src_posix, dst_posix, overwrite = _validate_move_args(ws, args, policy)
        size_bytes = src.stat().st_size if src.is_file() else 0
        alerts: list[str] = []
        if dst.exists() and overwrite:
            alerts.append(f"Overwrite warning: existing file '{dst_posix}' will be replaced.")
        return {
            "kind": "file_op",
            "tool": tool_name,
            "action": "move",
            "source": src_posix,
            "destination": dst_posix,
            "is_dir": src.is_dir(),
            "size_bytes": size_bytes,
            "alerts": alerts,
        }

    if tool_name == "fs.delete_file":
        rel_path = args.get("path")
        target = resolve_safe_path(ws, rel_path, policy, for_write=True)
        if not target.exists():
            raise FileNotFoundError(f"File not found: {rel_path}")
        if not target.is_file():
            raise ValueError(f"Refusing to delete non-file path: {rel_path}")
        rel_posix = target.relative_to(ws).as_posix()
        return {
            "kind": "file_op",
            "tool": tool_name,
            "action": "delete",
            "path": rel_posix,
            "size_bytes": target.stat().st_size,
            "alerts": [],
        }

    if tool_name == "fs.patch_file":
        _, rel_posix, before_norm, after_norm, _, rehydrated_count, alerts = _compute_patch_result(
            ws, vault, args, policy
        )
        is_new_file = False
    elif tool_name == "fs.replace_range":
        _, rel_posix, before_norm, after_norm, _, rehydrated_count, alerts = _compute_replace_range_result(
            ws, vault, args, policy
        )
        is_new_file = False
    elif tool_name == "fs.write_file":
        _, rel_posix, before_norm, after_norm, _, rehydrated_count, alerts, is_new_file = _compute_write_result(
            ws, vault, args, policy
        )
    else:
        return {"kind": "args", "tool": tool_name, "args": args, "alerts": []}

    before_masked, _ = vault.redact(before_norm, source=rel_posix, record=True)
    after_masked, _ = vault.redact(after_norm, source=rel_posix, record=False)

    # Warn if an overwrite accidentally drops existing secrets that were on disk
    if tool_name == "fs.write_file" and not is_new_file:
        existing_phs = vault.list_placeholders_for_source(rel_posix)
        dropped = [ph for ph in existing_phs if ph in before_masked and ph not in after_masked]
        if dropped:
            alerts = list(alerts) + [
                f"Existing secret placeholder(s) in '{rel_posix}' would be removed by full overwrite: {', '.join(dropped)}"
            ]

    diff = _build_structured_diff(
        rel_posix,
        before_masked,
        after_masked,
        is_new_file=is_new_file,
        alerts=alerts,
    )
    diff["rehydrated_count"] = rehydrated_count
    diff["tool"] = tool_name
    return diff


def execute_fs_tool(
    workspace: Path,
    vault: RedactionVault,
    name: str,
    args: dict[str, Any],
) -> FsExecutionResult:
    """Execute one of the built-in fs.* tools inside workspace."""
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be an object.")

    ws = workspace.resolve()
    policy = IgnorePolicy(ws)

    if name == "fs.list_files":
        sub = args.get("path") or "."
        root = ws if sub in (".", "./", "") else resolve_safe_path(ws, sub, policy, for_write=False)
        if not root.exists():
            raise FileNotFoundError(f"Path not found: {sub}")
        pattern = args.get("pattern")
        offset = args.get("offset", 0)
        limit = args.get("limit")
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1):
            raise ValueError("limit must be a positive integer.")

        files = []
        for p in _iter_workspace_files(ws, root, policy):
            rel = p.relative_to(ws).as_posix()
            if pattern:
                if not (fnmatch.fnmatchcase(p.name, pattern) or fnmatch.fnmatchcase(rel, pattern)):
                    continue
            files.append(rel)

        if offset > 0 or limit is not None:
            total_files = len(files)
            sliced = files[offset : (offset + limit if limit is not None else None)]
            return FsExecutionResult(
                output=json.dumps({
                    "files": sliced,
                    "total_files": total_files,
                    "offset": offset,
                    "has_more": (offset + len(sliced)) < total_files,
                }),
                source=None,
            )
        return FsExecutionResult(output=json.dumps({"files": files}), source=None)

    if name == "fs.read_file":
        rel_path = args.get("path")
        target = resolve_safe_path(ws, rel_path, policy, for_write=False)
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {rel_path}")
        rel_posix = target.relative_to(ws).as_posix()
        text, _ = _read_text_with_eol(target)
        return FsExecutionResult(output=text, source=rel_posix)

    if name == "fs.read_lines":
        rel_path = args.get("path")
        target = resolve_safe_path(ws, rel_path, policy, for_write=False)
        if not target.is_file():
            raise FileNotFoundError(f"File not found: {rel_path}")
        rel_posix = target.relative_to(ws).as_posix()

        start = args.get("start", 1)
        limit = args.get("limit", 100)
        if not isinstance(start, int) or isinstance(start, bool) or start < 1:
            raise ValueError("start must be a positive integer (>= 1).")
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            raise ValueError("limit must be a positive integer (>= 1).")
        limit = min(limit, 500)

        text, _ = _read_text_with_eol(target)
        all_lines = text.splitlines()
        total = len(all_lines)
        if total == 0:
            return FsExecutionResult(
                output=f"File: {rel_posix} (empty file, 0 lines)",
                source=rel_posix,
            )
        if start > total:
            return FsExecutionResult(
                output=f"File: {rel_posix} (start={start} exceeds total_lines={total})",
                source=rel_posix,
            )

        end = min(total, start + limit - 1)
        has_more = end < total
        width = len(str(end))
        numbered = [
            f"{idx:>{width}} | {all_lines[idx - 1]}"
            for idx in range(start, end + 1)
        ]
        header = f"File: {rel_posix} (lines {start}-{end} of {total}, has_more={'true' if has_more else 'false'})"
        return FsExecutionResult(output=header + "\n" + "\n".join(numbered), source=rel_posix)

    if name == "fs.grep":
        pattern = args.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("pattern must be a non-empty string.")
        sub = args.get("path") or "."
        root = ws if sub in (".", "./", "") else resolve_safe_path(ws, sub, policy, for_write=False)
        if not root.exists():
            raise FileNotFoundError(f"Path not found: {sub}")

        glob_pat = args.get("glob")
        case_sensitive = args.get("case_sensitive", True)
        fixed_strings = args.get("fixed_strings", False)
        max_results = args.get("max_results", 50)
        if not isinstance(max_results, int) or isinstance(max_results, bool) or max_results < 1:
            raise ValueError("max_results must be a positive integer.")
        max_results = min(max_results, 200)

        flags = 0 if case_sensitive else re.IGNORECASE
        regex_expr = re.escape(pattern) if fixed_strings else pattern
        try:
            compiled = re.compile(regex_expr, flags)
        except re.error as exc:
            raise ValueError(f"Invalid grep regex '{pattern}': {exc}") from exc

        matches: list[str] = []
        total_redacted = 0
        truncated_matches = False

        for f_path in _iter_workspace_files(ws, root, policy):
            rel = f_path.relative_to(ws).as_posix()
            if glob_pat and not (fnmatch.fnmatchcase(f_path.name, glob_pat) or fnmatch.fnmatchcase(rel, glob_pat)):
                continue
            try:
                text, _ = _read_text_with_eol(f_path)
            except (UnicodeDecodeError, ValueError, OSError):
                continue

            for line_no, line in enumerate(text.splitlines(), start=1):
                if compiled.search(line):
                    masked_line, r_count = vault.redact(line, source=rel)
                    total_redacted += r_count
                    matches.append(f"{rel}:{line_no}: {masked_line}")
                    if len(matches) >= max_results:
                        truncated_matches = True
                        break
            if truncated_matches:
                break

        if not matches:
            return FsExecutionResult(
                output=f"No matches for '{pattern}'.",
                already_redacted=True,
                redacted_count=0,
            )

        footer = f"\n... [Search capped at {max_results} matches]" if truncated_matches else ""
        return FsExecutionResult(
            output="\n".join(matches) + footer,
            already_redacted=True,
            redacted_count=total_redacted,
        )

    if name == "fs.patch_file":
        target, rel_posix, before_norm, after_norm, eol, rehydrated_count, alerts = _compute_patch_result(
            ws, vault, args, policy
        )
        target.write_bytes(_restore_eol(after_norm, eol).encode("utf-8"))
        before_masked, _ = vault.redact(before_norm, source=rel_posix, record=True)
        after_masked, _ = vault.redact(after_norm, source=rel_posix, record=False)
        diff = _build_structured_diff(rel_posix, before_masked, after_masked, alerts=alerts)
        msg = f"Patched {rel_posix} (+{diff['additions']} -{diff['deletions']} lines)."
        if rehydrated_count:
            msg += f" Restored {rehydrated_count} redacted placeholder(s) locally."
        if alerts:
            msg += " ALERTS: " + " | ".join(alerts)
        if diff["unified"]:
            msg += "\n" + diff["unified"]
        return FsExecutionResult(
            output=msg,
            already_redacted=True,
            rehydrated_count=rehydrated_count,
            alerts=alerts,
            source=rel_posix,
        )

    if name == "fs.replace_range":
        target, rel_posix, before_norm, after_norm, eol, rehydrated_count, alerts = _compute_replace_range_result(
            ws, vault, args, policy
        )
        target.write_bytes(_restore_eol(after_norm, eol).encode("utf-8"))
        before_masked, _ = vault.redact(before_norm, source=rel_posix, record=True)
        after_masked, _ = vault.redact(after_norm, source=rel_posix, record=False)
        diff = _build_structured_diff(rel_posix, before_masked, after_masked, alerts=alerts)
        msg = f"Updated lines in {rel_posix} (+{diff['additions']} -{diff['deletions']} lines)."
        if rehydrated_count:
            msg += f" Restored {rehydrated_count} redacted placeholder(s) locally."
        if alerts:
            msg += " ALERTS: " + " | ".join(alerts)
        if diff["unified"]:
            msg += "\n" + diff["unified"]
        return FsExecutionResult(
            output=msg,
            already_redacted=True,
            rehydrated_count=rehydrated_count,
            alerts=alerts,
            source=rel_posix,
        )

    if name == "fs.write_file":
        target, rel_posix, _, after_norm, eol, rehydrated_count, alerts, is_new_file = _compute_write_result(
            ws, vault, args, policy
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        final_bytes = _restore_eol(after_norm, eol).encode("utf-8")
        target.write_bytes(final_bytes)
        verb = "Created" if is_new_file else "Wrote"
        msg = f"Successfully {verb.lower()} {len(final_bytes)} bytes to {rel_posix}."
        if rehydrated_count:
            msg += f" Restored {rehydrated_count} redacted placeholder(s) locally."
        if alerts:
            msg += " ALERTS: " + " | ".join(alerts)
        return FsExecutionResult(
            output=msg,
            already_redacted=True,
            rehydrated_count=rehydrated_count,
            alerts=alerts,
            source=rel_posix,
        )

    if name == "fs.move_file":
        src, dst, src_posix, dst_posix, overwrite = _validate_move_args(ws, args, policy)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() and overwrite and dst.is_file():
            dst.unlink()
        shutil.move(str(src), str(dst))
        vault.record_rename(src_posix, dst_posix)
        return FsExecutionResult(
            output=f"Moved '{src_posix}' -> '{dst_posix}'.",
            already_redacted=True,
            source=dst_posix,
        )

    if name == "fs.delete_file":
        rel_path = args.get("path")
        target = resolve_safe_path(ws, rel_path, policy, for_write=True)
        if not target.exists():
            raise FileNotFoundError(f"File not found: {rel_path}")
        if not target.is_file():
            raise ValueError(f"Refusing to delete non-file path: {rel_path}")
        rel_posix = target.relative_to(ws).as_posix()
        size_bytes = target.stat().st_size
        target.unlink()
        return FsExecutionResult(
            output=f"Deleted '{rel_posix}' ({size_bytes} bytes).",
            already_redacted=True,
            source=rel_posix,
        )

    raise ValueError(f"Unknown fs tool: {name}")

