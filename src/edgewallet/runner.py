"""Command line runner for offline wallet backup inspection.

All operations are strictly local: no network access is performed and no
file outside the directory supplied by the caller is ever touched.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

MNEMONIC_LENGTHS = (12, 15, 18, 21, 24)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
WIF_RE = re.compile(r"^[5KLc9][1-9A-HJ-NP-Za-km-z]{50,51}$")
MNEMONIC_SPLIT_RE = re.compile(r"[\s,]+")


@dataclass
class Finding:
    """A single candidate key or mnemonic discovered in a backup file."""

    kind: str
    value: str
    source: str = ""
    line: int = 0
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "value": self.value,
            "source": self.source,
            "line": self.line,
            "notes": list(self.notes),
        }


@dataclass
class ScanReport:
    """Aggregated result of scanning a directory of wallet backups."""

    root: str
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "findings": [item.as_dict() for item in self.findings],
            "errors": list(self.errors),
        }


class MnemonicValidator:
    """Validates the shape of a BIP39 style mnemonic phrase.

    Word membership is checked against an optional wordlist file supplied by
    the caller so that no dictionary is embedded in the source tree.
    """

    def __init__(self, wordlist: Optional[Iterable[str]] = None) -> None:
        self._words = {word.strip().lower() for word in wordlist} if wordlist else None

    @classmethod
    def from_file(cls, path: Path) -> "MnemonicValidator":
        text = Path(path).read_text(encoding="utf-8")
        return cls(word for word in text.split() if word)

    def split(self, phrase: str) -> List[str]:
        cleaned = phrase.strip().lower()
        if not cleaned:
            return []
        return [part for part in MNEMONIC_SPLIT_RE.split(cleaned) if part]

    def validate(self, phrase: str) -> List[str]:
        """Return a list of human readable problems; empty means valid."""
        words = self.split(phrase)
        problems: List[str] = []
        if len(words) not in MNEMONIC_LENGTHS:
            problems.append(
                "word count %d is not one of %s"
                % (len(words), ", ".join(str(n) for n in MNEMONIC_LENGTHS))
            )
        for index, word in enumerate(words, start=1):
            if not word.isalpha():
                problems.append("word %d contains non alphabetic characters" % index)
        if self._words is not None:
            unknown = [word for word in words if word not in self._words]
            for word in unknown:
                problems.append("word %r is not present in the supplied wordlist" % word)
        return problems

    def is_valid(self, phrase: str) -> bool:
        return not self.validate(phrase)


class KeyNormalizer:
    """Normalizes raw key material found in wallet backups."""

    def normalize(self, raw: str) -> str:
        value = raw.strip()
        if value.lower().startswith("0x"):
            value = value[2:]
        value = re.sub(r"[\s:_-]", "", value)
        return value.lower()

    def classify(self, raw: str) -> Optional[str]:
        """Classify a candidate as hex key material or a WIF style string."""
        value = self.normalize(raw)
        if not value:
            return None
        if HEX_RE.match(value) and len(value) in (32, 64):
            return "hex-key"
        stripped = raw.strip()
        if WIF_RE.match(stripped):
            return "wif-key"
        return None

    def fingerprint(self, raw: str) -> str:
        """Deterministic short fingerprint used to redact key material."""
        value = self.normalize(raw)
        if not value:
            return ""
        total = 0
        for char in value:
            total = (total * 31 + ord(char)) % 0xFFFFFFFF
        return "%08x" % total


class BackupScanner:
    """Scans wallet backup files below a base directory for key material."""

    CANDIDATE_RE = re.compile(r"[0-9A-Za-z:_-]{20,}")

    def __init__(
        self,
        normalizer: Optional[KeyNormalizer] = None,
        validator: Optional[MnemonicValidator] = None,
    ) -> None:
        self.normalizer = normalizer or KeyNormalizer()
        self.validator = validator or MnemonicValidator()

    def iter_files(self, root: Path) -> Iterable[Path]:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                yield path

    def _extract_phrase(self, line: str) -> Optional[str]:
        """Return a mnemonic phrase contained in a backup line, if any.

        Backup files often wrap the phrase behind a label such as
        ``phrase: word word ...``.  Labels and punctuation are stripped so the
        word count reflects only the mnemonic words themselves.
        """
        body = line
        if ":" in body:
            body = body.split(":", 1)[1]
        words = [word for word in self.validator.split(body) if word.isalpha()]
        if len(words) in MNEMONIC_LENGTHS:
            return " ".join(words)
        return None

    def scan_text(self, text: str, source: str = "") -> List[Finding]:
        findings: List[Finding] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            phrase = self._extract_phrase(stripped)
            if phrase is not None:
                problems = self.validator.validate(phrase)
                findings.append(
                    Finding(
                        kind="mnemonic",
                        value=phrase,
                        source=source,
                        line=line_no,
                        notes=problems,
                    )
                )
            for candidate in self.CANDIDATE_RE.findall(stripped):
                kind = self.normalizer.classify(candidate)
                if kind is None:
                    continue
                findings.append(
                    Finding(
                        kind=kind,
                        value=self.normalizer.normalize(candidate),
                        source=source,
                        line=line_no,
                        notes=["fingerprint:%s" % self.normalizer.fingerprint(candidate)],
                    )
                )
        return findings

    def scan_directory(self, base: Path) -> ScanReport:
        root = Path(base)
        report = ScanReport(root=str(root))
        if not root.exists():
            report.errors.append("base directory does not exist: %s" % root)
            return report
        if not root.is_dir():
            report.errors.append("base path is not a directory: %s" % root)
            return report
        for path in self.iter_files(root):
            relative = path.relative_to(root).as_posix()
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                report.errors.append("%s: %s" % (relative, exc))
                continue
            report.files_scanned += 1
            report.findings.extend(self.scan_text(text, source=relative))
        return report


class CliRunner:
    """Subcommand dispatcher for the edge-wallet-private entry point."""

    def __init__(self) -> None:
        self.normalizer = KeyNormalizer()
        self.validator = MnemonicValidator()

    def build_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(
            prog="edge-wallet-private",
            description="Offline inspection of edge wallet backups and key material.",
        )
        parser.add_argument("--version", action="store_true", help="print version and exit")
        sub = parser.add_subparsers(dest="command")

        validate = sub.add_parser("validate", help="validate a mnemonic phrase")
        validate.add_argument("phrase", nargs="+", help="mnemonic words")
        validate.add_argument("--wordlist", help="optional path to a wordlist file")

        normalize = sub.add_parser("normalize", help="normalize a raw key string")
        normalize.add_argument("raw", help="raw key material")

        scan = sub.add_parser("scan", help="scan a directory of wallet backups")
        scan.add_argument("base", help="directory containing backups")
        scan.add_argument("--json", action="store_true", help="emit JSON output")
        scan.add_argument("--wordlist", help="optional path to a wordlist file")
        return parser

    def run(self, argv: Optional[Sequence[str]] = None) -> int:
        parser = self.build_parser()
        args = parser.parse_args(list(argv) if argv is not None else None)

        if args.version:
            from edgewallet import __version__

            print(__version__)
            return 0

        if args.command == "validate":
            return self._handle_validate(args)
        if args.command == "normalize":
            return self._handle_normalize(args)
        if args.command == "scan":
            return self._handle_scan(args)
        parser.print_help()
        return 2

    def _handle_validate(self, args: argparse.Namespace) -> int:
        validator = self.validator
        if args.wordlist:
            validator = MnemonicValidator.from_file(Path(args.wordlist))
        phrase = " ".join(args.phrase)
        problems = validator.validate(phrase)
        if problems:
            for problem in problems:
                print("invalid: %s" % problem)
            return 1
        print("valid mnemonic with %d words" % len(validator.split(phrase)))
        return 0

    def _handle_normalize(self, args: argparse.Namespace) -> int:
        normalized = self.normalizer.normalize(args.raw)
        kind = self.normalizer.classify(args.raw) or "unknown"
        print(json.dumps({"kind": kind, "normalized": normalized}))
        return 0

    def _handle_scan(self, args: argparse.Namespace) -> int:
        validator = self.validator
        if args.wordlist:
            validator = MnemonicValidator.from_file(Path(args.wordlist))
        scanner = BackupScanner(normalizer=self.normalizer, validator=validator)
        report = scanner.scan_directory(Path(args.base))
        if args.json:
            print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
        else:
            for finding in report.findings:
                print("%s:%d %s %s" % (finding.source, finding.line, finding.kind, finding.value))
            print("scanned %d files, %d findings" % (report.files_scanned, len(report.findings)))
        return 1 if report.errors else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    return CliRunner().run(argv)


if __name__ == "__main__":
    sys.exit(main())
