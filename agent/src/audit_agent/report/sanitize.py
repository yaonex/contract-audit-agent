"""Markdown and HTML safety sanitization for untrusted LLM-generated text.

Jinja2 autoescape only escapes HTML (&, <, >, ", '). It does NOT prevent:
- Code fences (``` or ~~~) closing early and injecting raw markdown.
- Headings (#, ##) injecting unexpected top-level sections into the report.
- List markers (-, *, +, 1.) breaking table cells or list structures.
- Raw HTML tags executing in browsers or breaking markdown parsers.
"""
import html
import re
from pathlib import Path


def sanitize_markdown(text: str | None) -> str:
    """Sanitize multi-line markdown text (e.g., description, exploit_path, recommendation).

    Preserves paragraph structure and line breaks, but defangs markdown formatting
    injections and HTML tags.
    """
    if not text:
        return ""

    # 1. Escape HTML characters (<, >, &)
    sanitized = html.escape(text, quote=False)

    # 2. Defang markdown code fences: 3 or more backticks or tildes
    sanitized = re.sub(r"`{3,}", lambda m: "\\" + "\\".join(m.group(0)), sanitized)
    sanitized = re.sub(r"~{3,}", lambda m: "\\" + "\\".join(m.group(0)), sanitized)

    # 3. Defang headings at line start (#, ##, ###, etc.)
    sanitized = re.sub(r"(?m)^(\s*)(#{1,6})(\s+)", r"\1\\\2\3", sanitized)

    # 4. Defang list markers at line start (-, *, +, 1., 2., etc.)
    sanitized = re.sub(r"(?m)^(\s*)([-*+])(\s+)", r"\1\\\2\3", sanitized)
    sanitized = re.sub(r"(?m)^(\s*)(\d+)\.(\s+)", r"\1\2\.\3", sanitized)

    return sanitized


def sanitize_markdown_inline(text: str | None) -> str:
    """Sanitize single-line text (e.g., titles, table cell contents).

    Replaces newlines with spaces and escapes pipes (|) to prevent table layout corruption.
    """
    if not text:
        return ""

    # Flatten newlines
    flattened = " ".join(text.splitlines())
    # Escape pipe characters for markdown table integrity
    escaped_pipe = flattened.replace("|", "\\|")
    return sanitize_markdown(escaped_pipe)



_WIN_PATH = re.compile(
    r"[a-zA-Z]:[\\/](?:[^<>:\"/\\|?*\n\r\t\s'`]+[\\/])*[^<>:\"/\\|?*\n\r\t\s'`]+"
)
_UNIX_PATH = re.compile(
    r"(?<![a-zA-Z0-9_:/])/(?:[a-zA-Z0-9_.\-]+/)+[a-zA-Z0-9_.\-]*"
)


def sanitize_paths(text: str | None, root: Path | str | None = None) -> str:
    """Sanitize absolute machine paths in free text.

    - Paths relative to root (or cwd) are converted to relative POSIX paths.
    - All other absolute paths (POSIX or Windows) are replaced with '<abs-path>'.
    """
    if not text:
        return ""
    base = Path(root).resolve() if root else Path.cwd().resolve()

    # 1. Replace Windows drive paths
    sanitized = _WIN_PATH.sub("<abs-path>", text)

    # 2. Replace UNIX absolute paths
    def _replace_unix(match: re.Match[str]) -> str:
        raw = match.group(0).rstrip(".,;:)")
        trailer = match.group(0)[len(raw):]
        try:
            rel = Path(raw).resolve().relative_to(base)
            return rel.as_posix() + trailer
        except (ValueError, OSError, RuntimeError):
            return "<abs-path>" + trailer

    return _UNIX_PATH.sub(_replace_unix, sanitized)
