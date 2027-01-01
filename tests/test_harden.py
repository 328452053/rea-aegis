import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rea_aegis.artifacts import ArtifactError, Limits
from rea_aegis.harden import (
    RECEIPT,
    InvalidOmissions,
    ReceiptFileMismatch,
    ReceiptInventoryMismatch,
    ReceiptMismatchSummary,
    canonical,
    file_digest,
    harden,
    verify,
)


class HardenTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.output = self.root / "input", self.root / "output"
        self.source.mkdir()
        (self.source / "main.js").write_text("console.log(42);\n")
        (self.source / "main.js.map").write_text(
            json.dumps({"version": 3, "mappings": ""})
        )

    def harden(self):
        return harden(self.source, self.output, remove_maps=True)

    def test_copy_removes_only_opted_in_map_and_preserves_input(self):
        result = self.harden()
        self.assertEqual(result["removed_files"], 1)
        self.assertEqual(
            (self.output / "main.js").read_bytes(),
            (self.source / "main.js").read_bytes(),
        )
        self.assertTrue((self.source / "main.js.map").exists())
        self.assertFalse((self.output / "main.js.map").exists())
        self.assertTrue(verify(self.output, result["receipt_sha256"])["receipt_pinned"])

    def test_dry_run_without_matches_never_creates_or_verifies_a_copy(self):
        (self.source / "main.js.map").rename(self.source / "index.json")
        with (
            patch.object(Path, "mkdir") as mkdir,
            patch("rea_aegis.harden.verify") as check,
        ):
            plan = harden(self.source, self.output, remove_maps=True, dry_run=True)
            mkdir.assert_not_called()
            check.assert_not_called()
        self.assertEqual(plan["kept_files"], 2)
        self.assertEqual(plan["removed"], [])
        self.assertEqual(plan["removed_bytes"], 0)
        with patch("rea_aegis.harden.RECEIPT_LIMIT", 10):
            with self.assertRaisesRegex(ArtifactError, "Receipt exceeds"):
                harden(self.source, self.output, remove_maps=True, dry_run=True)

    def test_dry_run_rejects_unusable_output_paths(self):
        self.output.mkdir()
        sentinel = self.output / "existing"
        sentinel.write_bytes(b"untouched")
        for path, error in (
            (self.output, FileExistsError),
            (sentinel, FileExistsError),
            (self.source / "nested", ArtifactError),
            (self.root / "missing" / "copy", OSError),
        ):
            with self.subTest(path=path), self.assertRaises(error):
                harden(self.source, path, remove_maps=True, dry_run=True)
        self.assertEqual(sentinel.read_bytes(), b"untouched")
        self.assertFalse((self.root / "missing").exists())

    @unittest.skipIf(os.name == "nt", "Requires POSIX symlink creation")
    def test_dry_run_treats_dangling_output_link_as_occupied(self):
        target = self.root / "missing"
        self.output.symlink_to(target, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            harden(self.source, self.output, remove_maps=True, dry_run=True)
        self.assertTrue(self.output.is_symlink())
        self.assertFalse(target.exists())

    def test_explicit_omit_is_exact_not_glob(self):
        (self.source / ".env").write_text("HOST=localhost")
        result = harden(self.source, self.output, omit=[".env"])
        self.assertEqual(result["removed_files"], 1)
        self.assertTrue((self.output / "main.js.map").exists())

    def test_invalid_omissions_stop_before_hashing_and_preserve_existing_output(self):
        (self.source / "assets").mkdir()
        self.output.mkdir()
        sentinel = self.output / "existing"
        sentinel.write_bytes(b"untouched")
        for name, missing, directories in (
            ("*.map", ("*.map",), ()),
            ("assets", (), ("assets",)),
        ):
            with (
                self.subTest(name=name),
                patch("rea_aegis.harden.file_digest") as digest,
            ):
                with self.assertRaises(InvalidOmissions) as caught:
                    harden(self.source, self.output, remove_maps=True, omit=[name])
                digest.assert_not_called()
                self.assertEqual(caught.exception.missing, missing)
                self.assertEqual(caught.exception.directories, directories)
                self.assertEqual(sentinel.read_bytes(), b"untouched")

    def test_empty_directories_are_preserved_and_verified(self):
        (self.source / "cache" / "empty").mkdir(parents=True)
        self.harden()
        self.assertTrue((self.output / "cache/empty").is_dir())
        (self.output / "cache/empty").rmdir()
        with self.assertRaisesRegex(ArtifactError, "directory inventory.*cache/empty"):
            verify(self.output)

    def test_no_overwrite_or_nested_output(self):
        self.output.mkdir()
        (self.output / "sentinel").write_text("original")
        with self.assertRaises(FileExistsError):
            self.harden()
        self.assertEqual((self.output / "sentinel").read_text(), "original")
        for output in [self.source, self.source / "nested", self.root]:
            with self.assertRaises(ArtifactError):
                harden(self.source, output, remove_maps=True)

    def test_hardening_at_entry_limit_allows_one_generated_receipt(self):
        def tiny_limits(**kwargs):
            return Limits(**({"files": 2} | kwargs))

        (self.source / "main.js.map").rename(self.source / "metadata.json")
        with patch("rea_aegis.harden.Limits", side_effect=tiny_limits):
            result = self.harden()
            self.assertEqual(result["kept_files"], 2)
            self.assertTrue(verify(self.output, result["receipt_sha256"])["ok"])
            (self.source / ".env").write_text("HOST=localhost")
            with self.assertRaisesRegex(ArtifactError, "Entry limit"):
                harden(self.source, self.root / "extra", omit=[".env"])

    def test_larger_budget_applies_to_every_pass_and_preserves_the_receipt(self):
        (self.source / "main.js.map").rename(self.source / "metadata.json")
        baseline = self.harden()
        copy = self.root / "another"

        def tiny_limits(**kwargs):
            return Limits(**({"files": 1} | kwargs))

        with patch("rea_aegis.harden.Limits", side_effect=tiny_limits):
            with self.assertRaisesRegex(ArtifactError, "Entry limit"):
                harden(self.source, copy, remove_maps=True)
            self.assertFalse(copy.exists())
            result = harden(self.source, copy, remove_maps=True, max_entries=2)
            self.assertEqual(result["receipt_sha256"], baseline["receipt_sha256"])
            with self.assertRaisesRegex(ArtifactError, "Entry limit"):
                verify(copy)
            self.assertTrue(verify(copy, max_entries=2)["ok"])

    def test_entry_budget_accepts_zero_and_rejects_invalid_values(self):
        empty = self.root / "empty"
        empty.mkdir()
        harden(empty, self.output, remove_maps=True, max_entries=0)
        self.assertEqual(verify(self.output, max_entries=0)["files"], 0)
        for value in (True, -1, 3.5, "3"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ArtifactError, "max_entries"):
                    harden(
                        empty, self.root / "other", remove_maps=True, max_entries=value
                    )
                with self.assertRaisesRegex(ArtifactError, "max_entries"):
                    verify(self.output, max_entries=value)
                self.assertFalse((self.root / "other").exists())

    def test_reserved_receipt_directory_is_rejected_before_copying(self):
        (self.source / RECEIPT).mkdir()
        with patch("rea_aegis.harden.file_digest") as digest:
            with self.assertRaisesRegex(ArtifactError, "reserved receipt path"):
                self.harden()
        digest.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_omit_cannot_bypass_reserved_receipt_check_before_hashing(self):
        entry = self.source / RECEIPT.upper()
        entry.write_bytes(b"original")
        if not (self.source / RECEIPT).exists():
            entry = entry.rename(self.source / RECEIPT)
        for preview in (True, False):
            with (
                self.subTest(preview=preview),
                patch("rea_aegis.harden.file_digest") as digest,
            ):
                with self.assertRaisesRegex(ArtifactError, "reserved receipt path"):
                    harden(self.source, self.output, omit=[entry.name], dry_run=preview)
                digest.assert_not_called()
                self.assertFalse(self.output.exists())
                self.assertEqual(entry.read_bytes(), b"original")

    def test_receipt_name_is_reserved_only_at_the_root(self):
        nested = Path("assets") / RECEIPT
        (self.source / nested.parent).mkdir()
        (self.source / nested).write_bytes(b"nested")
        result = self.harden()
        self.assertEqual((self.output / nested).read_bytes(), b"nested")
        self.assertTrue(verify(self.output, result["receipt_sha256"])["ok"])

    def test_uninterpretable_maps_are_not_deleted_by_suffix(self):
        (self.source / "main.js.map").write_text("runtime lookup table")
        with self.assertRaises(ArtifactError):
            self.harden()
        self.assertFalse(self.output.exists())

    def test_map_budget_must_be_a_nonnegative_integer(self):
        for value in (True, -1, 3.5, "3"):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ArtifactError, "max_map_bytes"),
            ):
                harden(self.source, self.output, remove_maps=True, max_map_bytes=value)
            self.assertFalse(self.output.exists())

    def test_map_budget_skips_explicit_omissions_and_rejects_before_parsing(self):
        with patch("rea_aegis.harden.source_map") as parse:
            with self.assertRaisesRegex(ArtifactError, "--max-map-bytes"):
                harden(self.source, self.output, remove_maps=True, max_map_bytes=0)
            self.assertFalse(self.output.exists())
            harden(
                self.source,
                self.output,
                remove_maps=True,
                max_map_bytes=0,
                omit=["main.js.map"],
            )
            parse.assert_not_called()
        receipt = json.loads((self.output / RECEIPT).read_bytes())
        self.assertEqual(receipt["removed"][0]["reason"], "explicit-omit")

    def test_map_budget_rejects_before_hashing_even_earlier_files(self):
        for preview in (True, False):
            with (
                self.subTest(preview=preview),
                patch("rea_aegis.harden.file_digest", wraps=file_digest) as digest,
                patch("rea_aegis.harden.source_map") as parse,
            ):
                with self.assertRaisesRegex(ArtifactError, "--max-map-bytes"):
                    harden(
                        self.source,
                        self.output,
                        remove_maps=True,
                        max_map_bytes=1,
                        dry_run=preview,
                    )
                digest.assert_not_called()
                parse.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_map_budget_is_rechecked_if_a_map_grows_after_inventory(self):
        path = self.source / "main.js.map"
        size = path.stat().st_size

        def grow_before_digest(item, destination=None):
            if item == path:
                item.write_bytes(item.read_bytes() + b" ")
            return file_digest(item, destination)

        with (
            patch("rea_aegis.harden.file_digest", side_effect=grow_before_digest),
            patch("rea_aegis.harden.source_map") as parse,
        ):
            with self.assertRaisesRegex(ArtifactError, "--max-map-bytes"):
                harden(self.source, self.output, remove_maps=True, max_map_bytes=size)
            parse.assert_not_called()
            self.assertFalse(self.output.exists())

    def test_map_budget_does_not_determine_read_allocation_or_receipt(self):
        first = self.harden()
        second = harden(
            self.source, self.root / "other", remove_maps=True, max_map_bytes=10**30
        )
        self.assertEqual(first["receipt_sha256"], second["receipt_sha256"])

    def test_reproducible_receipt_without_ambient_paths_or_timestamps(self):
        first = self.harden()
        other = self.root / "other"
        second = harden(self.source, other, remove_maps=True)
        self.assertEqual(first["receipt_sha256"], second["receipt_sha256"])
        self.assertNotIn(str(self.root), (other / RECEIPT).read_text())

    def test_modified_missing_or_unexpected_files_fail(self):
        self.harden()
        original = (self.output / "main.js").read_bytes()
        (self.output / "main.js").write_bytes(b"tampered")
        with self.assertRaises(ArtifactError):
            verify(self.output)
        (self.output / "main.js").write_bytes(original)
        (self.output / "extra").write_bytes(b"")
        with self.assertRaises(ArtifactError):
            verify(self.output)
        (self.output / "extra").unlink()
        (self.output / "main.js").unlink()
        with self.assertRaises(ArtifactError):
            verify(self.output)

    def test_inventory_error_identifies_missing_and_unexpected_files(self):
        self.harden()
        (self.output / "main.js").rename(self.output / "renamed.js")
        with self.assertRaisesRegex(
            ArtifactError,
            r"file inventory differs: 1 missing, first 'main\.js'.*"
            r"1 unexpected, first 'renamed\.js'",
        ):
            verify(self.output)

    def test_inventory_samples_are_bounded_and_stop_before_hashing(self):
        self.harden()
        names = [f"extra-{i:02}.js" for i in range(12)]
        for name in reversed(names):
            (self.output / name).touch()
        with patch("rea_aegis.harden.file_digest") as digest:
            with self.assertRaises(ReceiptInventoryMismatch) as caught:
                verify(self.output)
            digest.assert_not_called()
        self.assertEqual(
            caught.exception.inventory,
            {"files": {"unexpected": {"count": 12, "paths": names[:10]}}},
        )

    def test_summary_bounds_sorted_examples_but_counts_all_changes(self):
        names = [f"part-{i:02}.js" for i in range(12)]
        for name in names:
            (self.source / name).touch()
        self.harden()
        path = self.output / RECEIPT
        receipt = json.loads(path.read_bytes())
        receipt["files"].reverse()
        path.write_bytes(canonical(receipt))
        for name in names:
            (self.output / name).write_bytes(b"changed")

        with patch("rea_aegis.harden.file_digest", wraps=file_digest) as digest:
            with self.assertRaises(ReceiptFileMismatch) as first:
                verify(self.output)
            self.assertEqual(first.exception.path, names[-1])
            digest.assert_called_once_with(self.output / names[-1])
            digest.reset_mock()
            with self.assertRaises(ReceiptMismatchSummary) as caught:
                verify(self.output, summarize_mismatches=True)
            self.assertEqual(digest.call_count, len(names) + 1)  # main.js is unchanged
        summary = caught.exception
        self.assertEqual(summary.count, 12)
        self.assertEqual(summary.field_counts, {"sha256": 12, "bytes": 12})
        self.assertEqual([item["path"] for item in summary.examples], names[:10])

    def test_summary_stops_before_hashing_on_wrong_pin_or_inventory(self):
        self.harden()
        (self.output / "extra").touch()
        with patch("rea_aegis.harden.file_digest") as digest:
            with self.assertRaisesRegex(ArtifactError, "externally pinned"):
                verify(self.output, "0" * 64, summarize_mismatches=True)
            with self.assertRaises(ReceiptInventoryMismatch):
                verify(self.output, summarize_mismatches=True)
            digest.assert_not_called()

    def test_summary_does_not_report_partial_counts_if_inventory_changes(self):
        self.harden()
        (self.output / "main.js").write_bytes(b"changed")

        def add_after_read(path):
            facts = file_digest(path)
            (self.output / "extra").touch()
            return facts

        with (
            patch("rea_aegis.harden.file_digest", side_effect=add_after_read),
            self.assertRaisesRegex(ArtifactError, "inventory changed"),
        ):
            verify(self.output, summarize_mismatches=True)

    def test_verify_reports_file_replaced_by_directory_under_both_kinds(self):
        self.harden()
        path = self.output / "main.js"
        path.unlink()
        path.mkdir()
        with self.assertRaises(ReceiptInventoryMismatch) as caught:
            verify(self.output)
        self.assertEqual(
            caught.exception.inventory,
            {
                "files": {"missing": {"count": 1, "paths": ["main.js"]}},
                "directories": {"unexpected": {"count": 1, "paths": ["main.js"]}},
            },
        )

    def test_verify_distinguishes_invalid_pins_and_accepts_uppercase_hex(self):
        result = harden(self.source, self.output, remove_maps=True)
        sha = result["receipt_sha256"]
        self.assertTrue(verify(self.output, sha.upper())["receipt_pinned"])
        with self.assertRaisesRegex(ValueError, "64-character hexadecimal"):
            verify(self.output, "invalid")
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(self.output, "0" * 64)

    def test_receipt_is_not_its_own_trust_anchor(self):
        result = self.harden()
        value = json.loads((self.output / RECEIPT).read_bytes())
        replacement = b"tampered"
        (self.output / "main.js").write_bytes(replacement)
        value["files"][0].update(
            sha256=hashlib.sha256(replacement).hexdigest(), bytes=len(replacement)
        )
        (self.output / RECEIPT).write_bytes(canonical(value))
        self.assertTrue(verify(self.output)["ok"])
        with self.assertRaises(ArtifactError):
            verify(self.output, result["receipt_sha256"])

    def test_receipt_paths_cannot_escape_output(self):
        self.harden()
        value = json.loads((self.output / RECEIPT).read_text())
        for path in ["../secret", "/absolute", "a/../b", "a\\b", "C:/file", "a//b"]:
            value["files"][0]["path"] = path
            (self.output / RECEIPT).write_bytes(canonical(value))
            with self.assertRaises(ArtifactError):
                verify(self.output)

    def test_oversized_receipt_is_rejected_before_copying(self):
        with patch("rea_aegis.harden.RECEIPT_LIMIT", 10):
            with self.assertRaisesRegex(ArtifactError, "Receipt exceeds"):
                self.harden()
        self.assertFalse(self.output.exists())

    def test_hardening_does_not_return_a_digest_for_a_replaced_receipt(self):
        def replace_and_verify(root, **kwargs):
            path = root / RECEIPT
            path.write_bytes(path.read_bytes() + b" ")
            return verify(root, **kwargs)

        with patch("rea_aegis.harden.verify", side_effect=replace_and_verify):
            with self.assertRaisesRegex(ArtifactError, "Receipt changed"):
                self.harden()
        self.assertFalse(self.output.exists())

    def test_external_pin_accepts_hex_case_and_identifies_invalid_input(self):
        digest = self.harden()["receipt_sha256"]
        self.assertTrue(verify(self.output, digest.upper())["receipt_pinned"])
        with self.assertRaisesRegex(ArtifactError, "64-character hexadecimal"):
            verify(self.output, "z" * 64)

    def test_file_digest_in_receipt_must_be_hexadecimal(self):
        self.harden()
        path = self.output / RECEIPT
        value = json.loads(path.read_bytes())
        value["files"][0]["sha256"] = "g" * 64
        path.write_bytes(canonical(value))
        with patch("rea_aegis.harden.tree_inventory") as inventory:
            with self.assertRaisesRegex(ArtifactError, "Invalid file receipt"):
                verify(self.output)
        inventory.assert_not_called()

    def test_receipt_parser_recursion_error_is_reported_as_an_artifact_error(self):
        self.harden()
        with patch("rea_aegis.harden.parse_json", side_effect=RecursionError) as parse:
            with self.assertRaisesRegex(ArtifactError, "JSON nesting") as caught:
                verify(self.output)
        parse.assert_called_once_with((self.output / RECEIPT).read_bytes())
        self.assertIsInstance(caught.exception.__cause__, RecursionError)

    def test_decoded_array_is_not_a_receipt(self):
        self.harden()
        (self.output / RECEIPT).write_bytes(b"[]")
        with self.assertRaisesRegex(ArtifactError, "Unsupported receipt schema"):
            verify(self.output)

    def test_copy_failure_removes_only_new_output(self):
        from rea_aegis.harden import file_digest

        def fail_copy(path, destination=None):
            if destination is not None:
                raise OSError("controlled write failure")
            return file_digest(path)

        with patch("rea_aegis.harden.file_digest", side_effect=fail_copy):
            with self.assertRaises(OSError):
                self.harden()
        self.assertFalse(self.output.exists())
        self.assertTrue((self.source / "main.js").exists())

    def test_missing_output_during_cleanup_does_not_mask_copy_error(self):
        from rea_aegis.harden import file_digest

        def fail_copy(path, destination=None):
            if destination is not None:
                self.output.rmdir()
                raise OSError("controlled copy failure")
            return file_digest(path)

        with patch("rea_aegis.harden.file_digest", side_effect=fail_copy):
            with self.assertRaisesRegex(OSError, "controlled copy failure"):
                self.harden()
        self.assertFalse(self.output.exists())

    def test_source_map_changed_after_hash_is_not_silently_removed(self):
        from rea_aegis.harden import file_digest

        def replace_after_hash(path, destination=None):
            nonlocal changed
            result = file_digest(path, destination)
            if path.name.endswith(".map") and not changed:
                changed = True
                path.write_text(json.dumps({"version": 3, "mappings": "AAAA"}))
            return result

        # The replacement grows the first map and preserves the second's size.
        for original in ("", "CAAA"):
            changed = False
            (self.source / "main.js.map").write_text(
                json.dumps({"version": 3, "mappings": original})
            )
            with (
                self.subTest(original=original),
                patch("rea_aegis.harden.file_digest", side_effect=replace_after_hash),
                self.assertRaisesRegex(ArtifactError, "changed while classifying"),
            ):
                self.harden()
            self.assertFalse(self.output.exists())

    @unittest.skipIf(os.name == "nt", "POSIX executable mode")
    def test_executable_mode_is_preserved_and_checked(self):
        (self.source / "main.js").chmod(0o755)
        self.harden()
        self.assertTrue(os.access(self.output / "main.js", os.X_OK))
        (self.output / "main.js").chmod(0o644)
        with self.assertRaises(ReceiptFileMismatch) as caught:
            verify(self.output)
        self.assertEqual(caught.exception.path, "main.js")
        self.assertEqual(caught.exception.mismatched_fields, ("executable",))
        with self.assertRaises(ReceiptMismatchSummary) as summary:
            verify(self.output, summarize_mismatches=True)
        self.assertEqual(summary.exception.field_counts, {"executable": 1})

    @unittest.skipIf(os.name == "nt", "Requires POSIX symlink creation")
    def test_link_input_is_refused_even_when_omitted(self):
        (self.source / "link").symlink_to("main.js")
        with self.assertRaises(ArtifactError):
            harden(self.source, self.output, omit=["link"])
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
