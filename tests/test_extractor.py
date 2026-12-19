import tempfile
import unittest
from pathlib import Path

from edgewallet.runner import (
    BackupScanner,
    CliRunner,
    KeyNormalizer,
    MnemonicValidator,
)

SAMPLE_WORDS = [
    "abandon",
    "ability",
    "able",
    "about",
    "above",
    "absent",
    "absorb",
    "abstract",
    "absurd",
    "abuse",
    "access",
    "accident",
]


class MnemonicValidatorTests(unittest.TestCase):
    def test_valid_phrase_is_accepted(self):
        validator = MnemonicValidator(SAMPLE_WORDS)
        phrase = " ".join(SAMPLE_WORDS)
        self.assertEqual(validator.validate(phrase), [])
        self.assertTrue(validator.is_valid(phrase))

    def test_wrong_length_and_unknown_words_are_reported(self):
        validator = MnemonicValidator(SAMPLE_WORDS)
        problems = validator.validate("abandon ability notaword")
        self.assertTrue(any("word count" in problem for problem in problems))
        self.assertTrue(any("notaword" in problem for problem in problems))
        self.assertFalse(validator.is_valid("abandon ability notaword"))


class KeyNormalizerTests(unittest.TestCase):
    def test_normalize_strips_prefix_and_separators(self):
        normalizer = KeyNormalizer()
        raw = "0x" + "AB" * 32
        self.assertEqual(normalizer.normalize(raw), "ab" * 32)
        self.assertEqual(normalizer.classify(raw), "hex-key")

    def test_fingerprint_is_deterministic(self):
        normalizer = KeyNormalizer()
        first = normalizer.fingerprint("0x" + "ab" * 32)
        second = normalizer.fingerprint("AB" * 32)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 8)


class BackupScannerTests(unittest.TestCase):
    def test_scan_directory_reports_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "backup.txt").write_text(
                "phrase: " + " ".join(SAMPLE_WORDS) + "\n" + "key " + "cd" * 32 + "\n",
                encoding="utf-8",
            )
            scanner = BackupScanner(validator=MnemonicValidator(SAMPLE_WORDS))
            report = scanner.scan_directory(base)
            self.assertEqual(report.files_scanned, 1)
            self.assertEqual(report.errors, [])
            kinds = sorted(finding.kind for finding in report.findings)
            self.assertIn("mnemonic", kinds)
            self.assertIn("hex-key", kinds)

    def test_scan_missing_directory_records_error(self):
        scanner = BackupScanner()
        report = scanner.scan_directory(Path("/nonexistent-edgewallet-path"))
        self.assertEqual(report.files_scanned, 0)
        self.assertEqual(len(report.errors), 1)


class CliRunnerTests(unittest.TestCase):
    def test_normalize_command_emits_json(self):
        runner = CliRunner()
        code = runner.run(["normalize", "0x" + "ef" * 32])
        self.assertEqual(code, 0)

    def test_validate_command_fails_on_bad_phrase(self):
        runner = CliRunner()
        code = runner.run(["validate", "abandon", "ability"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
