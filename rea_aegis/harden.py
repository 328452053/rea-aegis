"""Explicit directory-copy hardening with externally pinnable hash receipts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from collections import Counter
from pathlib import Path, PurePosixPath

from . import __version__
from .artifacts import (
    ArtifactError,
    Limits,
    TreeEntryLimitError,
    directory_members,
    parse_json,
    regular_file,
    require_directory,
)
from .audit import source_map

RECEIPT = ".rea-aegis.json"
RECEIPT_LIMIT = 4 * 1024 * 1024
REPORT_PATH_LIMIT = 10
SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")


class InvalidOmissions(ArtifactError):
    """Portable --omit paths that did not match regular input files."""

    def __init__(self, missing: tuple[str, ...], directories: tuple[str, ...]):
        super().__init__(missing, directories)
        self.missing = missing
        self.directories = directories

    def __str__(self) -> str:
        return "Every --omit must name an existing regular input file"


class SourceMapSyntaxError(ArtifactError):
    def __init__(self, path: str, location: dict[str, int]):
        super().__init__(
            f"Cannot classify map for automatic removal: {path}. "
            f"Invalid JSON at line {location['line']}, column {location['column']}."
        )
        self.path = path
        self.location = location


class SourceMapTooLarge(ArtifactError):
    """A candidate for automatic removal exceeds the parsing budget."""

    def __init__(
        self, path: str, size: int, limit: int, *, summary: dict | None = None
    ):
        super().__init__(
            f"Cannot classify {path} ({size} bytes) with --max-map-bytes {limit}"
        )
        self.path = path
        self.size = size
        self.limit = limit
        self.summary = summary


class ReceiptInventoryMismatch(ArtifactError):
    """Missing or unexpected entries found before checking file contents."""

    def __init__(self, inventory: dict):
        super().__init__(inventory)
        self.inventory = inventory

    def __str__(self) -> str:
        messages = []
        for group, changes in self.inventory.items():
            label = "file" if group == "files" else "directory"
            details = [
                f"{change['count']} {kind}, first {change['paths'][0]!r}"
                for kind, change in changes.items()
            ]
            messages.append(f"Output {label} inventory differs: " + "; ".join(details))
        return ". ".join(messages)


class ReceiptFileMismatch(ArtifactError):
    """A file in the output inventory differs from its recorded metadata."""

    def __init__(self, path: str, mismatched_fields: tuple[str, ...]):
        super().__init__(path, mismatched_fields)
        self.path = path
        self.mismatched_fields = mismatched_fields

    def __str__(self) -> str:
        return f"Output file differs from receipt: {self.path}"


class ReceiptMismatchSummary(ArtifactError):
    """File differences found after a full pass over a matching inventory."""

    def __init__(self, count: int, field_counts: dict, examples: list[dict]):
        super().__init__(count, field_counts, examples)
        self.count = count
        self.field_counts = field_counts
        self.examples = examples

    def __str__(self) -> str:
        return f"Files differing from receipt: {self.count}"


def canonical(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode()


def safe_relative(value: str) -> str:
    if (
        not value
        or "\\" in value
        or ":" in value
        or "\0" in value
        or any(part in ("", ".", "..") for part in value.split("/"))
        or PurePosixPath(value).is_absolute()
    ):
        raise ArtifactError(f"Not a portable relative file path: {value!r}")
    return value


def file_digest(path: Path, destination: Path | None = None) -> dict:
    digest = hashlib.sha256()
    size = 0
    with regular_file(path) as source:
        mode = stat.S_IMODE(os.fstat(source.fileno()).st_mode) & 0o777
        output = None
        try:
            if destination is not None:
                destination.parent.mkdir(parents=True, exist_ok=True)
                output = destination.open("xb")
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                digest.update(chunk)
                if output is not None:
                    output.write(chunk)
        finally:
            if output is not None:
                output.close()
        if destination is not None:
            destination.chmod(mode)
    return {
        "sha256": digest.hexdigest(),
        "bytes": size,
        "executable": bool(mode & 0o111),
    }


def tree_inventory(
    root: Path,
    *,
    max_entries: int | None = None,
    includes_receipt: bool = False,
    map_sizes: dict[str, int] | None = None,
) -> tuple[list[str], list[str]]:
    paths, directories = [], []
    # Only inventory here; byte hashing/copying is streamed separately.
    if max_entries is None:
        max_entries = Limits().files
    elif type(max_entries) is not int or max_entries < 0:
        raise ArtifactError("max_entries must be a nonnegative integer")
    limits = Limits(
        files=max_entries + int(includes_receipt), file_bytes=0, total_bytes=0
    )
    try:
        for item in directory_members(root, limits):
            if item.kind == "directory":
                directories.append(safe_relative(item.path))
                continue
            if item.kind != "file":
                raise ArtifactError(
                    f"Hardening/verification refuses {item.kind}: {item.path}"
                )
            paths.append(safe_relative(item.path))
            if map_sizes is not None and item.path.lower().endswith(".map"):
                map_sizes[item.path] = item.size
    except TreeEntryLimitError as error:
        if not includes_receipt:
            raise
        # Report the same units as the caller's budget. At most one entry
        # in the lower bound can be the generated receipt.
        raise TreeEntryLimitError(
            error.directory, max_entries, error.minimum_entries - 1
        ) from error
    return sorted(paths), sorted(directories)


def _check_map_sizes(sizes: dict[str, int], limit: int) -> None:
    oversized = sorted(name for name, size in sizes.items() if size > limit)
    if not oversized:
        return

    def example(name: str) -> dict:
        return {"path": name, "map_bytes": sizes[name]}

    first = oversized[0]
    raise SourceMapTooLarge(
        first,
        sizes[first],
        limit,
        summary={
            "count": len(oversized),
            "largest": example(max(oversized, key=sizes.__getitem__)),
            "examples": [example(name) for name in oversized[:REPORT_PATH_LIMIT]],
        },
    )


def _check_source_map(path: Path, name: str, facts: dict, limit: int) -> None:
    # A file may have grown since inventory. Check its hashed size again.
    size = facts["bytes"]
    if size > limit:
        raise SourceMapTooLarge(name, size, limit)
    # Read only the size we hashed, even when the configured budget is huge.
    with regular_file(path) as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise ArtifactError(f"Input changed while classifying source map: {name}")
        data = stream.read(size)
    if hashlib.sha256(data).hexdigest() != facts["sha256"]:
        raise ArtifactError(f"Input changed while classifying source map: {name}")
    location = {}
    if source_map(data, syntax_location=location) is None:
        if location:
            raise SourceMapSyntaxError(name, location)
        raise ArtifactError(f"Cannot classify map for automatic removal: {name}")


def _receipt_path_occupied(source: Path) -> bool:
    # A directory listing preserves spelling even when a lookup ignores case.
    # Ask this directory directly, without following a link at the receipt path.
    try:
        (source / RECEIPT).lstat()
    except FileNotFoundError:
        return False
    return True


def _preview(output: Path, receipt: dict) -> dict:
    # A dangling symlink also occupies the destination. Only the real run
    # can check write access and claim the name with an exclusive mkdir.
    try:
        output.lstat()
    except FileNotFoundError:
        if not stat.S_ISDIR(output.parent.stat().st_mode):
            raise NotADirectoryError(
                f"Output parent is not a directory: {output.parent}"
            )
    else:
        raise FileExistsError(f"Output already exists: {output}")

    removed = receipt["removed"]
    return {
        "dry_run": True,
        "output": str(output),
        "kept_files": len(receipt["files"]),
        "removed_files": len(removed),
        "removed_bytes": sum(row["bytes"] for row in removed),
        "removed": [
            {key: row[key] for key in ("path", "bytes", "reason")} for row in removed
        ],
    }


def harden(
    source: Path,
    output: Path,
    *,
    remove_maps: bool = False,
    omit: list[str] | None = None,
    max_map_bytes: int | None = None,
    max_entries: int | None = None,
    dry_run: bool = False,
) -> dict:
    if max_map_bytes is None:
        max_map_bytes = Limits().file_bytes
    elif not remove_maps:
        raise ArtifactError("--max-map-bytes requires --remove-source-maps")
    elif type(max_map_bytes) is not int or max_map_bytes < 0:
        raise ArtifactError("max_map_bytes must be a nonnegative integer")
    if not remove_maps and not omit:
        raise ArtifactError(
            "Select --remove-source-maps or at least one explicit --omit file"
        )
    source, output = source.absolute(), output.absolute()
    require_directory(
        source, "Hardening requires a regular directory, not a symlink/archive"
    )
    # Resolve existing parents before deciding containment, including parent aliases.
    resolved_source, resolved_output = source.resolve(), output.resolve()
    if resolved_output.is_relative_to(
        resolved_source
    ) or resolved_source.is_relative_to(resolved_output):
        raise ArtifactError("Input and output must be disjoint directories")
    map_sizes = {}
    names, directories = tree_inventory(
        source, max_entries=max_entries, map_sizes=map_sizes if remove_maps else None
    )
    if RECEIPT in names or RECEIPT in directories or _receipt_path_occupied(source):
        raise ArtifactError(
            f"Input already uses the reserved receipt path {RECEIPT}. "
            "Use the original release directory."
        )
    omitted = {safe_relative(name) for name in (omit or [])}
    unmatched = omitted.difference(names)
    if unmatched:
        directory_paths = unmatched.intersection(directories)
        raise InvalidOmissions(
            missing=tuple(sorted(unmatched - directory_paths)),
            directories=tuple(sorted(directory_paths)),
        )
    for name in omitted:
        map_sizes.pop(name, None)
    _check_map_sizes(map_sizes, max_map_bytes)
    removed, kept, before = [], [], {}
    for name in names:
        path = source / name
        facts = file_digest(path)
        is_map = name in map_sizes
        if is_map:
            _check_source_map(path, name, facts, max_map_bytes)
        before[name] = facts
        if name in omitted or is_map:
            removed.append(
                {
                    "path": name,
                    **before[name],
                    "reason": "explicit-omit" if name in omitted else "source-map",
                }
            )
        else:
            kept.append({"path": name, **facts})
    receipt = {
        "schema_version": 1,
        "tool_version": __version__,
        "files": kept,
        "directories": directories,
        "removed": removed,
        "policy": {"remove_source_maps": remove_maps, "omit": sorted(omitted)},
    }
    encoded = canonical(receipt)
    if len(encoded) > RECEIPT_LIMIT:
        raise ArtifactError("Receipt exceeds 4 MiB")
    if dry_run:
        return _preview(output, receipt)
    # Exclusive directory creation; never overwrite an existing output.
    output.mkdir(mode=0o700)
    output_info = output.stat()
    try:
        for directory in directories:
            (output / directory).mkdir(parents=True, exist_ok=True)
        removed_names = {row["path"] for row in removed}
        for name in names:
            if name not in removed_names:
                facts = file_digest(source / name, output / name)
                if facts != before[name]:
                    raise ArtifactError(f"Input changed during copy: {name}")
        if tree_inventory(source, max_entries=max_entries) != (names, directories):
            raise ArtifactError("Input inventory changed during hardening")
        for name in names:
            if file_digest(source / name) != before[name]:
                raise ArtifactError(f"Input changed during hardening: {name}")
        with (output / RECEIPT).open("xb") as stream:
            stream.write(encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        verification = verify(output, max_entries=max_entries)
        if verification["receipt_sha256"] != digest:
            raise ArtifactError("Receipt changed during hardening")
        return {
            "output": str(output),
            "kept_files": len(kept),
            "removed_files": len(removed),
            "receipt_sha256": digest,
            "verification": verification,
        }
    except BaseException as error:
        # Only remove the exact directory created by this invocation.
        try:
            current = output.lstat()
            if (current.st_dev, current.st_ino) == (
                output_info.st_dev,
                output_info.st_ino,
            ):
                shutil.rmtree(output)
        except FileNotFoundError:
            pass
        except OSError as cleanup_error:
            error.add_note(f"Could not clean up the output directory: {cleanup_error}")
        raise


def _inventory_changes(actual: set[str], expected: set[str]) -> dict:
    # Keep exact totals but bound the number of paths sent to CI logs.
    return {
        kind: {"count": len(paths), "paths": sorted(paths)[:REPORT_PATH_LIMIT]}
        for kind, paths in (
            ("missing", expected - actual),
            ("unexpected", actual - expected),
        )
        if paths
    }


def verify(
    root: Path,
    expected_receipt: str | None = None,
    *,
    max_entries: int | None = None,
    summarize_mismatches: bool = False,
) -> dict:
    if expected_receipt is not None:
        if not isinstance(expected_receipt, str) or not SHA256_HEX.fullmatch(
            expected_receipt
        ):
            raise ArtifactError("Expected a 64-character hexadecimal receipt SHA-256")
        expected_receipt = expected_receipt.lower()
    require_directory(root, "Verification requires a regular directory")
    with regular_file(root / RECEIPT) as stream:
        data = stream.read(RECEIPT_LIMIT + 1)
    if len(data) > RECEIPT_LIMIT:
        raise ArtifactError("Receipt exceeds 4 MiB")
    digest = hashlib.sha256(data).hexdigest()
    if expected_receipt is not None and digest != expected_receipt:
        raise ArtifactError("Receipt does not match the externally pinned SHA-256")
    try:
        receipt = parse_json(data)
    except RecursionError as error:
        raise ArtifactError("Receipt JSON nesting exceeds the parser limit") from error
    if (
        not isinstance(receipt, dict)
        or type(receipt.get("schema_version")) is not int
        or receipt["schema_version"] != 1
        or not isinstance(receipt.get("files"), list)
        or not isinstance(receipt.get("directories"), list)
    ):
        raise ArtifactError("Unsupported receipt schema")
    expected = {}
    for row in receipt["files"]:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("path"), str)
            or type(row.get("bytes")) is not int
            or row["bytes"] < 0
            or not isinstance(row.get("sha256"), str)
            or not SHA256_HEX.fullmatch(row["sha256"])
            or type(row.get("executable")) is not bool
        ):
            raise ArtifactError("Invalid file receipt")
        name = safe_relative(row["path"])
        if name == RECEIPT or name in expected:
            raise ArtifactError("Duplicate or reserved receipt file path")
        expected[name] = {
            "sha256": row["sha256"].lower(),
            "bytes": row["bytes"],
            "executable": row["executable"],
        }
    directories = receipt["directories"]
    if any(not isinstance(name, str) for name in directories) or len(
        set(directories)
    ) != len(directories):
        raise ArtifactError("Invalid directory receipt")
    for name in directories:
        safe_relative(name)
    names, actual_directories = tree_inventory(
        root, max_entries=max_entries, includes_receipt=True
    )
    inventory = {}
    if files := _inventory_changes(set(names), set(expected) | {RECEIPT}):
        inventory["files"] = files
    if folders := _inventory_changes(set(actual_directories), set(directories)):
        inventory["directories"] = folders
    if inventory:
        raise ReceiptInventoryMismatch(inventory)
    # Windows does not preserve POSIX executable mode semantics.
    keys = ("sha256", "bytes") if os.name == "nt" else ("sha256", "bytes", "executable")
    count = 0
    field_counts = Counter()
    examples = []
    # Use the sorted inventory for samples and keep receipt order by default.
    for name in names if summarize_mismatches else expected:
        if name == RECEIPT:
            continue
        actual = file_digest(root / name)
        mismatched = tuple(key for key in keys if actual[key] != expected[name][key])
        if not mismatched:
            continue
        if not summarize_mismatches:
            raise ReceiptFileMismatch(name, mismatched)
        count += 1
        field_counts.update(mismatched)
        if len(examples) < REPORT_PATH_LIMIT:
            examples.append({"path": name, "mismatched_fields": mismatched})
    if tree_inventory(root, max_entries=max_entries, includes_receipt=True) != (
        names,
        actual_directories,
    ):
        raise ArtifactError("Output inventory changed during verification")
    if count:
        raise ReceiptMismatchSummary(count, dict(field_counts), examples)
    return {
        "ok": True,
        "files": len(expected),
        "receipt_sha256": digest,
        "receipt_pinned": expected_receipt is not None,
        "scope": "file bytes and inventory; not runtime equivalence or a digital signature",
    }
