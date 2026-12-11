"""A defensive unified-diff parser.

Handles ``git diff`` output (including renames, mode changes, binary
markers, quoted paths) as well as plain ``diff -u`` output.  The parser
never trusts input: malformed hunks are skipped rather than crashing the
review, and counts are recomputed from the actual lines so a lying header
cannot inflate statistics.
"""

from __future__ import annotations

import re
from pathlib import Path

from patchcourt.models.changeset import ChangeKind, Changeset, FileChange, Hunk, LineKind
from patchcourt.utils.paths import detect_language, normalize_path

_HUNK_RE = re.compile(r"^@@ -(?P<os>\d+)(?:,(?P<oc>\d+))? \+(?P<ns>\d+)(?:,(?P<nc>\d+))? @@ ?(?P<section>.*)$")
_GIT_HEADER_RE = re.compile(r"^diff --git (?P<rest>.+)$")
_QUOTED_RE = re.compile(r'^"(?P<body>(?:[^"\\]|\\.)*)"$')
_ESCAPES = {"n": "\n", "t": "\t", '"': '"', "\\": "\\", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
#: git emits quoted paths only when they contain "unusual" characters.
_NEEDS_UNQUOTE = re.compile(r"[\t\n\r\"\\]")


class DiffParseError(ValueError):
    """Raised only for input that is not a diff at all."""


def _unquote(path: str) -> str:
    """Decode git's C-style quoted paths (``"a/caf\\303\\251.py"``)."""
    match = _QUOTED_RE.match(path)
    if not match:
        return path
    body = match.group("body")
    out: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _ESCAPES:
            out.append(_ESCAPES[nxt])
            i += 2
        elif nxt in "01234567":
            j = i + 1
            oct_digits = ""
            while j < len(body) and len(oct_digits) < 3 and body[j] in "01234567":
                oct_digits += body[j]
                j += 1
            try:
                out.append(bytes([int(oct_digits, 8)]).decode("utf-8", errors="replace"))
            except ValueError:
                out.append("?")
            i = j
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def _strip_prefix(path: str, prefix: str = "") -> str:
    """Remove a diff prefix (``a/``, ``b/``) and unquote when needed."""
    p = path.strip()
    if _NEEDS_UNQUOTE.search(p):
        p = _unquote(p)
    if p == "/dev/null":
        return ""
    if prefix and p.startswith(prefix):
        p = p[len(prefix) :]
    return p


def _split_git_header(rest: str) -> tuple[str, str]:
    """Split ``a/x b/y`` where both sides may contain spaces."""
    rest = rest.rstrip()
    if rest.startswith('"'):
        # quoted old path: find closing quote, then remainder is new path
        end = 1
        while end < len(rest):
            if rest[end] == "\\":
                end += 2
                continue
            if rest[end] == '"':
                break
            end += 1
        old = _unquote(rest[: end + 1])
        new = rest[end + 1 :].strip()
        return _strip_prefix(old, "a/"), _strip_prefix(new, "b/")
    # heuristic: new path starts at " b/" and old path at "a/"
    marker = rest.find(" b/")
    if marker != -1:
        old = rest[2:marker] if rest.startswith("a/") else rest[:marker]
        new = rest[marker + 3 :]
        return _strip_prefix(old, "a/"), _strip_prefix(new)
    # fallback: split at last space
    old, _, new = rest.rpartition(" ")
    return _strip_prefix(old, "a/"), _strip_prefix(new, "b/")


def _safe_path(raw: str) -> str | None:
    if not raw:
        return None
    try:
        path = normalize_path(raw)
    except (ValueError, TypeError):
        return None
    return path or None


def _parse_hunk_header(line: str) -> tuple[int, int, int, int, str] | None:
    m = _HUNK_RE.match(line)
    if not m:
        return None
    os_ = int(m.group("os"))
    oc = int(m.group("oc")) if m.group("oc") is not None else 1
    ns = int(m.group("ns"))
    nc = int(m.group("nc")) if m.group("nc") is not None else 1
    return os_, oc, ns, nc, (m.group("section") or "").strip()


class _FileBuilder:
    """Accumulates the sections of one file diff before freezing."""

    def __init__(self, old_path: str | None, new_path: str | None) -> None:
        self.old_path = old_path
        self.new_path = new_path
        self.kind: ChangeKind | None = None
        self.binary = False
        self.hunks: list[Hunk] = []
        self._current: Hunk | None = None
        self.old_remaining = 0
        self.new_remaining = 0
        self.saw_plus = False
        self.saw_minus = False
        self.explicit_kind = False

    # -- header bookkeeping -------------------------------------------------
    def set_kind(self, kind: ChangeKind) -> None:
        # An explicit git mode line outranks inference from /dev/null headers.
        self.kind = kind
        self.explicit_kind = True

    def rename(self, old: str, new: str) -> None:
        self.old_path = self.old_path or old
        self.new_path = new or self.new_path
        self.kind = ChangeKind.RENAMED

    # -- hunk handling ------------------------------------------------------
    def start_hunk(self, header: tuple[int, int, int, int, str]) -> None:
        os_, oc, ns, nc, section = header
        self._current = Hunk(old_start=os_, old_count=oc, new_start=ns, new_count=nc, header=section, lines=[])
        self.hunks.append(self._current)
        self.old_remaining = oc
        self.new_remaining = nc

    def consume(self, raw: str) -> None:
        """Feed one raw line (diff prefix intact) to the active hunk."""
        if self._current is None:
            return
        if not raw:
            kind, text = LineKind.CONTEXT, ""
        else:
            marker, text = raw[0], raw[1:]
            if marker == "+":
                kind = LineKind.ADDED
                self.new_remaining -= 1
                self.saw_plus = True
            elif marker == "-":
                kind = LineKind.REMOVED
                self.old_remaining -= 1
                self.saw_minus = True
            elif marker == "\\":
                kind = LineKind.NO_NEWLINE
            else:
                kind = LineKind.CONTEXT
                self.old_remaining -= 1
                self.new_remaining -= 1
        self._current.lines.append((kind, text))

    def hunk_complete(self) -> bool:
        return self._current is not None and self.old_remaining <= 0 and self.new_remaining <= 0

    # -- finalisation -------------------------------------------------------
    def build(self) -> FileChange | None:
        path = self.new_path or self.old_path
        if not path:
            return None
        kind = self.kind if self.explicit_kind else None
        if kind is None:
            if self.old_path is None or self.old_path == "/dev/null":
                kind = ChangeKind.ADDED
            elif self.new_path is None or self.new_path == "/dev/null":
                kind = ChangeKind.DELETED
            elif self.saw_plus and not self.saw_minus and not self.hunks:
                kind = ChangeKind.ADDED
            elif self.saw_minus and not self.saw_plus and not self.hunks:
                kind = ChangeKind.DELETED
            else:
                kind = ChangeKind.MODIFIED
        # recompute counts from real lines (never trust the header)
        added = sum(h.added_count for h in self.hunks)
        removed = sum(h.removed_count for h in self.hunks)
        old_path = self.old_path if self.old_path != path else None
        return FileChange(
            path=path,
            old_path=old_path,
            kind=kind,
            is_binary=self.binary,
            hunks=self.hunks,
            added_lines=added,
            removed_lines=removed,
            language=detect_language(path),
        )


def parse_unified_diff(text: str, *, source: str = "file") -> Changeset:
    """Parse unified diff text into a :class:`Changeset`.

    Raises :class:`DiffParseError` when the input contains no recognisable
    diff structures at all.
    """
    if text is None:
        raise DiffParseError("no diff text provided")
    if "\x00" in text:
        text = text.replace("\x00", "")
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if not lines:
        return Changeset(source=source, raw_diff=text)

    builders: list[FileChange] = []
    cur: _FileBuilder | None = None
    in_hunk = False
    saw_structure = False
    pending_old_path: str | None = None

    def flush() -> None:
        nonlocal cur, in_hunk
        if cur is not None:
            change = cur.build()
            if change is not None:
                builders.append(change)
        cur = None
        in_hunk = False

    for raw in lines:
        raw = raw.rstrip("\r")

        if raw.startswith("diff --git "):
            flush()
            saw_structure = True
            old, new = _split_git_header(raw[len("diff --git ") :])
            cur = _FileBuilder(_safe_path(old), _safe_path(new))
            continue

        if cur is None:
            # plain unified diff: start at --- / +++ pair
            if raw.startswith("--- "):
                pending_old_path = _strip_prefix(_unquote(raw[4:].split("\t")[0].strip()), "a/")
                continue
            if raw.startswith("+++ ") and pending_old_path is not None:
                saw_structure = True
                new = _strip_prefix(_unquote(raw[4:].split("\t")[0].strip()), "b/")
                cur = _FileBuilder(_safe_path(pending_old_path) or None, _safe_path(new) or None)
                pending_old_path = None
                continue
            continue

        # ---- inside a file section -------------------------------------
        if raw.startswith("@@"):
            header = _parse_hunk_header(raw)
            if header is not None:
                cur.start_hunk(header)
                in_hunk = True
                cur.saw_minus = cur.saw_minus or header[1] > 0 or "a/" in raw
                continue
            # malformed hunk header: skip it, keep previous hunk closed
            in_hunk = False
            cur._current = None
            continue

        if in_hunk and cur._current is not None:
            if raw == "" or raw[0] in " +-\\":
                # a line consisting solely of "" is an empty context line
                cur.consume(raw)
                if cur.hunk_complete():
                    in_hunk = False
                continue
            # anything else terminates the hunk (e.g. next file header text)
            in_hunk = False

        if raw.startswith("new file mode"):
            cur.set_kind(ChangeKind.ADDED)
            continue
        if raw.startswith(("old mode", "new mode", "index ", "similarity index", "dissimilarity index")):
            continue
        if raw.startswith("deleted file mode"):
            cur.set_kind(ChangeKind.DELETED)
            continue
        if raw.startswith("rename from "):
            cur.old_path = _safe_path(_unquote(raw[len("rename from ") :].strip())) or cur.old_path
            cur.set_kind(ChangeKind.RENAMED)
            continue
        if raw.startswith("rename to "):
            cur.new_path = _safe_path(_unquote(raw[len("rename to ") :].strip())) or cur.new_path
            cur.set_kind(ChangeKind.RENAMED)
            continue
        if raw.startswith("copy from "):
            cur.old_path = _safe_path(_unquote(raw[len("copy from ") :].strip())) or cur.old_path
            cur.set_kind(ChangeKind.COPIED)
            continue
        if raw.startswith("copy to "):
            cur.new_path = _safe_path(_unquote(raw[len("copy to ") :].strip())) or cur.new_path
            cur.set_kind(ChangeKind.COPIED)
            continue
        if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            cur.binary = True
            continue
        if raw.startswith("--- "):
            raw_path = _strip_prefix(_unquote(raw[4:].split("\t")[0].strip()), "a/")
            if raw_path:
                cur.old_path = _safe_path(raw_path) or cur.old_path
            continue
        if raw.startswith("+++ "):
            raw_path = _strip_prefix(_unquote(raw[4:].split("\t")[0].strip()), "b/")
            if raw_path:
                cur.new_path = _safe_path(raw_path) or cur.new_path
            continue
        if raw.startswith("diff "):
            # non-git diff header (e.g. "diff -ru a b")
            continue

    flush()
    if not saw_structure and not builders:
        raise DiffParseError("input does not look like a unified diff")
    return Changeset(files=builders, raw_diff=text, source=source)


def parse_unified_diff_file(path: str | Path, *, max_bytes: int = 50_000_000) -> Changeset:
    """Read and parse a diff file, refusing absurd sizes."""
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise DiffParseError(f"diff file too large: {size} bytes (limit {max_bytes})")
    return parse_unified_diff(p.read_text(encoding="utf-8", errors="replace"), source="file")


def detect_hunks(text: str) -> int:
    """Count hunk headers — cheap sanity check used by tests and the API."""
    return sum(1 for line in text.splitlines() if line.startswith("@@ "))
