#!/usr/bin/env python3
"""static fallback for go: a stamped, standalone snapshot of the
link table (landing + read-only redirect list). interactive
creation cannot fall back statically; this is the degraded form.
generated on publish, kept vm-local, never deployed.

usage: build-static.py [db-path] [out-dir]
"""
import html
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone

db_path = sys.argv[1] if len(sys.argv) > 1 else "data/go.db"
out_dir = sys.argv[2] if len(sys.argv) > 2 else "static"
os.makedirs(out_dir, exist_ok=True)

links = []
if os.path.exists(db_path):
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        links = [dict(r) for r in con.execute(
            "SELECT code, slug, url, disabled, expires_at, hits "
            "FROM links ORDER BY created_at DESC")]
    except sqlite3.Error:
        links = []
    con.close()

try:
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True,
                            cwd=os.path.dirname(os.path.dirname(
                                os.path.abspath(__file__)))).stdout.strip()
except OSError:
    commit = ""
stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

rows = "\n".join(
    f"<tr><td>{html.escape(l['code'])}</td>"
    f"<td>{html.escape(l['slug'] or '')}</td>"
    f"<td>{html.escape(l['url'])}</td>"
    f"<td>{'off' if l['disabled'] else 'live'}</td>"
    f"<td>{l['hits']}</td></tr>"
    for l in links) or '<tr><td colspan="5">no links in snapshot</td></tr>'

page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>go — static fallback</title>
<style>body{{font-family:monospace;background:#0a0f14;color:#d7e0e8;
margin:2rem auto;max-width:60rem;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #33404d;padding:.4rem;text-align:left;
overflow-wrap:anywhere}}</style></head>
<body>
<p><strong>static fallback — data as of {stamp}</strong>
(source commit {html.escape(commit or 'unknown')}, {len(links)} links)</p>
<h1>go</h1>
<p>oz's short links. this snapshot lists where each code and slug
pointed; resolving and creating need the live service.</p>
<table><tr><th>code</th><th>slug</th><th>destination</th>
<th>state</th><th>hits</th></tr>
{rows}
</table>
</body></html>
"""
with open(os.path.join(out_dir, "index.html"), "w") as f:
    f.write(page)
with open(os.path.join(out_dir, "links.json"), "w") as f:
    json.dump({"generated_at": stamp, "source_commit": commit,
               "links": links}, f, indent=2)
print(f"static fallback: {len(links)} links, stamped {stamp}, -> {out_dir}/")
