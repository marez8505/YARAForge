"""
report_generator.py — Generates forensic scan reports in HTML and JSON formats.

HTML report features:
- Dark theme optimized for forensic review
- Executive summary with severity distribution
- Findings table sortable by severity/rule/file
- Rule statistics (which rules triggered most)
- Per-file metadata (hashes, type, size, entropy)
- JSON structured output for integration with other tools
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Optional

from .engine.matcher import RuleMatch, FileMetadata
from .scanner import ScanResult
from .utils import format_file_size, now_iso


try:
    from jinja2 import Environment, BaseLoader
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False


# ---------------------------------------------------------------------------
# HTML template
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>YARAForge Scan Report</title>
<style>
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --surface2: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --critical: #f85149;
    --high: #ff7b72;
    --medium: #d29922;
    --low: #3fb950;
    --info: #58a6ff;
    --unknown: #8b949e;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; line-height: 1.6; }
  .container { max-width: 1400px; margin: 0 auto; padding: 2rem; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem; }
  header h1 { font-size: 2rem; font-weight: 700; color: var(--accent); }
  header .subtitle { color: var(--text-muted); margin-top: 0.25rem; }
  .badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }
  .badge-critical { background: rgba(248,81,73,0.15); color: var(--critical); }
  .badge-high { background: rgba(255,123,114,0.15); color: var(--high); }
  .badge-medium { background: rgba(210,153,34,0.15); color: var(--medium); }
  .badge-low { background: rgba(63,185,80,0.15); color: var(--low); }
  .badge-info { background: rgba(88,166,255,0.15); color: var(--info); }
  .badge-unknown { background: rgba(139,148,158,0.15); color: var(--unknown); }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
  .stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 1.25rem; }
  .stat-card .value { font-size: 2rem; font-weight: 700; line-height: 1; }
  .stat-card .label { color: var(--text-muted); font-size: 0.85rem; margin-top: 0.25rem; }
  .stat-critical .value { color: var(--critical); }
  .stat-high .value { color: var(--high); }
  .stat-medium .value { color: var(--medium); }
  .stat-matches .value { color: var(--accent); }
  section { margin-bottom: 2.5rem; }
  section h2 { font-size: 1.25rem; font-weight: 600; margin-bottom: 1rem; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
  table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 0.875rem; }
  th { background: var(--surface2); padding: 0.75rem 1rem; text-align: left; color: var(--text-muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; border-bottom: 1px solid var(--border); }
  td { padding: 0.75rem 1rem; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: var(--surface2); }
  .filename { font-family: 'Consolas', monospace; font-size: 0.85rem; word-break: break-all; }
  .rule-name { font-family: 'Consolas', monospace; font-size: 0.85rem; color: var(--accent); }
  .hash { font-family: 'Consolas', monospace; font-size: 0.75rem; color: var(--text-muted); }
  .matched-string { font-family: 'Consolas', monospace; font-size: 0.75rem; background: var(--surface2); padding: 0.1rem 0.3rem; border-radius: 3px; display: inline-block; margin: 0.1rem; max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .no-matches { text-align: center; padding: 3rem; color: var(--text-muted); }
  .no-matches .icon { font-size: 3rem; margin-bottom: 1rem; }
  footer { border-top: 1px solid var(--border); padding-top: 1rem; margin-top: 2rem; color: var(--text-muted); font-size: 0.8rem; }
  .mitre { font-size: 0.75rem; color: var(--text-muted); }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>&#x1F50D; YARAForge Scan Report</h1>
    <p class="subtitle">Generated: {{ report_time }} &bull; YARAForge v1.0.0</p>
  </header>

  <div class="summary-grid">
    <div class="stat-card">
      <div class="value">{{ rules_loaded }}</div>
      <div class="label">Rules Loaded</div>
    </div>
    <div class="stat-card">
      <div class="value">{{ files_scanned }}</div>
      <div class="label">Files Scanned</div>
    </div>
    <div class="stat-card stat-matches">
      <div class="value">{{ total_matches }}</div>
      <div class="label">Total Matches</div>
    </div>
    <div class="stat-card stat-critical">
      <div class="value">{{ severity_counts.get('critical', 0) }}</div>
      <div class="label">Critical</div>
    </div>
    <div class="stat-card stat-high">
      <div class="value">{{ severity_counts.get('high', 0) }}</div>
      <div class="label">High</div>
    </div>
    <div class="stat-card stat-medium">
      <div class="value">{{ severity_counts.get('medium', 0) }}</div>
      <div class="label">Medium</div>
    </div>
    <div class="stat-card">
      <div class="value">{{ scan_time }}</div>
      <div class="label">Scan Time (sec)</div>
    </div>
  </div>

  <section>
    <h2>Findings</h2>
    {% if matches %}
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>File</th>
          <th>Rule</th>
          <th>Description</th>
          <th>Matched Strings</th>
          <th>MITRE</th>
        </tr>
      </thead>
      <tbody>
        {% for match in matches %}
        <tr>
          <td><span class="badge badge-{{ match.severity }}">{{ match.severity.upper() }}</span></td>
          <td>
            <div class="filename">{{ match.file_path|basename }}</div>
            <div class="hash">MD5: {{ match.file_md5[:16] }}... | {{ format_size(match.file_size) }}</div>
          </td>
          <td><span class="rule-name">{{ match.rule_name }}</span></td>
          <td>{{ match.description }}</td>
          <td>
            {% for sm in match.string_matches[:5] %}
            <span class="matched-string" title="{{ sm.string_name }} @ 0x{{ '%08X' % sm.offset }}">{{ sm.string_name }}: {{ sm.matched_preview[:40] }}</span>
            {% endfor %}
            {% if match.string_matches|length > 5 %}
            <span class="matched-string">+{{ match.string_matches|length - 5 }} more</span>
            {% endif %}
          </td>
          <td><span class="mitre">{{ match.mitre_attack[:50] }}</span></td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
    <div class="no-matches">
      <div class="icon">&#x2705;</div>
      <div>No matches found. All scanned files appear clean.</div>
    </div>
    {% endif %}
  </section>

  <section>
    <h2>File Metadata</h2>
    <table>
      <thead>
        <tr><th>File</th><th>Size</th><th>Type</th><th>Entropy</th><th>MD5</th><th>SHA-256</th></tr>
      </thead>
      <tbody>
        {% for path, meta in file_metadata.items() %}
        <tr>
          <td class="filename">{{ path }}</td>
          <td>{{ format_size(meta.size) }}</td>
          <td>{{ meta.file_type }}</td>
          <td>{{ "%.4f"|format(meta.entropy) }}</td>
          <td class="hash">{{ meta.md5 }}</td>
          <td class="hash">{{ meta.sha256 }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Rule Statistics</h2>
    <table>
      <thead>
        <tr><th>Rule</th><th>Matches</th><th>Severity</th><th>Description</th></tr>
      </thead>
      <tbody>
        {% for rule_name, rule_matches in rule_stats.items() %}
        <tr>
          <td class="rule-name">{{ rule_name }}</td>
          <td>{{ rule_matches|length }}</td>
          <td><span class="badge badge-{{ rule_matches[0].severity }}">{{ rule_matches[0].severity.upper() }}</span></td>
          <td>{{ rule_matches[0].description }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </section>

  <footer>
    <p>YARAForge v1.0.0 &bull; Pure Python YARA Engine &bull; Author: Edward Marez &bull; github.com/marez8505/YARAForge</p>
  </footer>
</div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Report generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """
    Generates HTML and JSON reports from scan results.
    """

    def generate_html(
        self,
        result: ScanResult,
        output_path: Optional[str] = None,
    ) -> str:
        """
        Generate an HTML forensic report.

        Args:
            result: ScanResult from a Scanner.scan() call.
            output_path: If provided, write HTML to this path.

        Returns:
            HTML string.
        """
        if not JINJA2_AVAILABLE:
            return self._generate_html_no_jinja(result, output_path)

        env = Environment(loader=BaseLoader())

        # Register custom filters
        def basename_filter(path: str) -> str:
            return os.path.basename(path)

        def format_size_filter(size: int) -> str:
            return format_file_size(size)

        env.filters["basename"] = basename_filter
        env.filters["format_size"] = format_size_filter

        template = env.from_string(HTML_TEMPLATE)

        by_severity = result.matches_by_severity()
        severity_counts = {k: len(v) for k, v in by_severity.items()}

        # Sort matches: critical first, then high, medium, low, unknown
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
        sorted_matches = sorted(
            result.matches,
            key=lambda m: severity_order.get(m.severity, 5)
        )

        html = template.render(
            report_time=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            rules_loaded=result.rules_loaded,
            files_scanned=result.files_scanned,
            total_matches=result.total_matches,
            severity_counts=severity_counts,
            scan_time=f"{result.scan_time_seconds:.2f}",
            matches=sorted_matches,
            file_metadata=result.file_metadata,
            rule_stats=result.matches_by_rule(),
            format_size=format_file_size,
        )

        if output_path:
            os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(html)
            print(f"[+] HTML report written to: {output_path}")

        return html

    def generate_json(
        self,
        result: ScanResult,
        output_path: Optional[str] = None,
        indent: int = 2,
    ) -> str:
        """
        Generate a JSON report.

        Args:
            result: ScanResult.
            output_path: Optional file path to write JSON.
            indent: JSON indentation (0 for compact).

        Returns:
            JSON string.
        """
        report = {
            "yaraforge_version": "1.0.0",
            "report_generated": now_iso(),
            "summary": {
                "rules_loaded": result.rules_loaded,
                "files_scanned": result.files_scanned,
                "files_skipped": result.files_skipped,
                "files_errored": result.files_errored,
                "total_matches": result.total_matches,
                "matched_files": len(result.matched_files),
                "scan_time_seconds": round(result.scan_time_seconds, 3),
                "severity_distribution": {
                    k: len(v) for k, v in result.matches_by_severity().items()
                },
            },
            "matches": [
                self._match_to_dict(m) for m in result.matches
            ],
            "file_metadata": {
                path: {
                    "path": meta.path,
                    "size": meta.size,
                    "file_type": meta.file_type,
                    "md5": meta.md5,
                    "sha256": meta.sha256,
                    "entropy": meta.entropy,
                    "is_pe": meta.is_pe,
                    "is_elf": meta.is_elf,
                }
                for path, meta in result.file_metadata.items()
            },
            "errors": result.errors,
        }

        json_str = json.dumps(report, indent=indent, ensure_ascii=False)

        if output_path:
            os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(json_str)
            print(f"[+] JSON report written to: {output_path}")

        return json_str

    def _match_to_dict(self, match: RuleMatch) -> Dict:
        """Serialize a RuleMatch to a dict."""
        return {
            "rule_name": match.rule_name,
            "tags": match.tags,
            "meta": match.meta,
            "severity": match.severity,
            "file_path": match.file_path,
            "file_size": match.file_size,
            "file_md5": match.file_md5,
            "file_sha256": match.file_sha256,
            "string_matches": [
                {
                    "string_name": sm.string_name,
                    "string_type": sm.string_type,
                    "offset": sm.offset,
                    "offset_hex": f"0x{sm.offset:08X}",
                    "matched_preview": sm.matched_preview,
                }
                for sm in match.string_matches
            ],
        }

    def _generate_html_no_jinja(
        self, result: ScanResult, output_path: Optional[str]
    ) -> str:
        """Fallback HTML generation when Jinja2 is not available."""
        # Build a simplified HTML report
        matches_html = ""
        if result.matches:
            rows = []
            for m in result.matches:
                strings_preview = ", ".join(
                    f"{sm.string_name}:{sm.matched_preview[:20]}"
                    for sm in m.string_matches[:3]
                )
                rows.append(
                    f"<tr><td>{m.severity.upper()}</td>"
                    f"<td>{os.path.basename(m.file_path)}</td>"
                    f"<td>{m.rule_name}</td>"
                    f"<td>{m.description}</td>"
                    f"<td>{strings_preview}</td></tr>"
                )
            matches_html = "".join(rows)
        else:
            matches_html = "<tr><td colspan='5'>No matches found.</td></tr>"

        html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"/>
<title>YARAForge Report</title>
<style>body{{font-family:sans-serif;background:#0d1117;color:#e6edf3;padding:2rem;}}
table{{border-collapse:collapse;width:100%;}}
th,td{{border:1px solid #30363d;padding:0.5rem;text-align:left;}}
th{{background:#161b22;}}</style>
</head><body>
<h1>YARAForge Scan Report</h1>
<p>Rules: {result.rules_loaded} | Files: {result.files_scanned} | Matches: {result.total_matches}</p>
<table><thead><tr><th>Severity</th><th>File</th><th>Rule</th><th>Description</th><th>Strings</th></tr></thead>
<tbody>{matches_html}</tbody></table>
</body></html>"""

        if output_path:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(html)

        return html
