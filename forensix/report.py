"""HTML case report."""
import html

from . import __version__
from .core import now

STYLE = """body{font-family:'Times New Roman',serif;margin:32px;color:#1c1c1c}
h1,h2{color:#0b3c6d}h1{border-bottom:3px solid #f26a2a}
table{border-collapse:collapse;width:100%;margin:8px 0 22px;font-size:14px}
th{background:#0b3c6d;color:#fff;text-align:left}th,td{border:1px solid #b8c8da;padding:4px 7px;word-break:break-all}"""


def table(headers, rows):
    e = lambda v: html.escape(str(v))
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{e(v)}</td>" for v in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def write(path, case, examiner, sections, audit):
    """sections: list of (title, headers, rows)."""
    parts = [f"<!DOCTYPE html><meta charset='utf-8'><title>{html.escape(case)}</title><style>{STYLE}</style>",
             f"<h1>ForensiX case report: {html.escape(case)}</h1>",
             table(["Examiner", "Created", "Tool"], [[examiner, now(), f"ForensiX {__version__}"]])]
    for title, headers, rows in sections:
        parts.append(f"<h2>{html.escape(title)}</h2>")
        parts.append(table(headers, rows) if rows else "<p>No results.</p>")
    parts.append("<h2>Audit log</h2>" + table(["Action"], [[line] for line in audit.lines]))
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(parts))
    return path
