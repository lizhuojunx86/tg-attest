"""Guard: everything a user reads is English.

Since 0.3.0 the audience is compliance staff and brokers who read English. This fails if CJK
characters come back into:

  * string literals in src/tg_attest (program output, messages, help text, bundle text);
    docstrings and comments are not covered yet,
  * README.md, CHANGELOG.md and every Markdown file under docs/.

CHANGELOG.md may contain exactly one block between the markers below. It holds the
0.2.x -> 0.3.0 migration table, whose left column has to quote the old Chinese keys
verbatim so that users can search and replace them.

A second test applies the same scope to CJK punctuation and fullwidth forms (U+3000 to
U+303F, U+FF00 to U+FFEF). They sit outside U+4E00 to U+9FFF, so the first test would miss
a stray fullwidth colon or comma left over from a translation.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

CJK = re.compile("[一-鿿]")
FULLWIDTH = re.compile("[　-〿＀-￯]")
ALLOW_BEGIN = "<!-- cjk-allowed:begin -->"
ALLOW_END = "<!-- cjk-allowed:end -->"


def _src_dir() -> Path:
    cand = ROOT / "src" / "tg_attest"
    if not (cand / "record.py").is_file():
        pytest.fail("src/tg_attest not found")
    if "mutmut" in (cand / "record.py").read_text(encoding="utf-8"):
        pytest.skip("source is instrumented by mutmut; a static check on that copy means nothing")
    return cand


def _docstring_ids(tree: ast.AST) -> set[int]:
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                ids.add(id(body[0].value))
    return ids


def _string_literal_hits(pattern: re.Pattern) -> list[str]:
    hits = []
    for path in sorted(_src_dir().glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip = _docstring_ids(tree)
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and id(node) not in skip and pattern.search(node.value)):
                hits.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value[:60]!r}")
    return hits


def _markdown_files() -> list[Path]:
    files = [ROOT / "README.md", ROOT / "CHANGELOG.md", *sorted((ROOT / "docs").rglob("*.md"))]
    missing = [f for f in files[:2] if not f.is_file()]
    assert not missing, f"expected files are missing: {missing}"
    assert len(files) > 2, "docs/ has no Markdown files; the scan would prove nothing"
    return files


def _strip_allowed_block(path: Path, text: str) -> str:
    n_begin, n_end = text.count(ALLOW_BEGIN), text.count(ALLOW_END)
    if path.name != "CHANGELOG.md":
        assert n_begin == n_end == 0, f"{path.name}: exempt blocks are allowed only in CHANGELOG.md"
        return text
    assert n_begin == n_end and n_begin <= 1, \
        "CHANGELOG.md may contain at most one exempt block, with matching markers"
    return re.sub(re.escape(ALLOW_BEGIN) + ".*?" + re.escape(ALLOW_END), "", text, flags=re.S)


def _markdown_hits(pattern: re.Pattern) -> list[str]:
    hits = []
    for path in _markdown_files():
        text = _strip_allowed_block(path, path.read_text(encoding="utf-8"))
        for i, line in enumerate(text.splitlines(), 1):
            if pattern.search(line):
                hits.append(f"{path.relative_to(ROOT)}:{i}: {line.strip()[:60]!r}")
    return hits


def test_no_cjk_in_source_string_literals():
    hits = _string_literal_hits(CJK)
    assert not hits, "CJK in string literals:\n" + "\n".join(hits)


def test_no_cjk_in_user_facing_markdown():
    hits = _markdown_hits(CJK)
    assert not hits, "CJK in user-facing Markdown:\n" + "\n".join(hits)


def test_no_fullwidth_punctuation_in_the_same_scope():
    hits = _string_literal_hits(FULLWIDTH) + _markdown_hits(FULLWIDTH)
    assert not hits, "CJK punctuation or fullwidth forms:\n" + "\n".join(hits)


def test_the_guard_actually_detects_cjk(tmp_path):
    """The patterns and the block stripping must not silently match nothing."""
    assert CJK.search("record 记录")
    assert FULLWIDTH.search("a：b")
    assert not CJK.search("record content hash is self-consistent")
    fake = tmp_path / "CHANGELOG.md"
    text = f"x\n{ALLOW_BEGIN}\n旧\n{ALLOW_END}\n新\n"
    stripped = _strip_allowed_block(fake, text)
    assert "旧" not in stripped and "新" in stripped
    with pytest.raises(AssertionError):
        _strip_allowed_block(fake, text + f"{ALLOW_BEGIN}\n{ALLOW_END}\n")
    with pytest.raises(AssertionError):
        _strip_allowed_block(tmp_path / "README.md", text)
