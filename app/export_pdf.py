"""
export_pdf.py, build a PDF of the VAPT report.

Uses reportlab if present. If reportlab is not installed on the offline host,
falls back to returning a self-contained printable HTML document (the browser's
"Print to PDF" then produces the PDF with no extra dependency).
"""
import io
from datetime import date

import engine

RISK_COLORS = {
    "Critical": "#b00020", "High": "#e8590c", "Medium": "#f08c00",
    "Low": "#2f9e44", "Information": "#495057", "": "#868e96",
}


def build_pdf(rows, stats):
    try:
        return _build_with_reportlab(rows, stats)
    except Exception:
        # Fall back to printable HTML wrapped as a file.
        html = _build_html(rows, stats)
        return io.BytesIO(html.encode("utf-8"))


def _build_with_reportlab(rows, stats):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer,
    )

    bio = io.BytesIO()
    doc = SimpleDocTemplate(
        bio, pagesize=landscape(A4),
        leftMargin=10 * mm, rightMargin=10 * mm, topMargin=12 * mm, bottomMargin=12 * mm,
        title="VAPT Assessment Report",
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Title"], fontSize=18, spaceAfter=4)
    sub = ParagraphStyle("sub", parent=styles["Normal"], fontSize=9, textColor=colors.grey)
    cell = ParagraphStyle("cell", parent=styles["Normal"], fontSize=6.5, leading=8)
    cellb = ParagraphStyle("cellb", parent=cell, fontName="Helvetica-Bold")

    story = []
    story.append(Paragraph("Quarterly VAPT Assessment Report", h1))
    story.append(Paragraph(f"Generated {date.today().strftime('%B %d, %Y')} &nbsp;·&nbsp; "
                           f"{stats['total']} findings &nbsp;·&nbsp; "
                           f"{stats['critical']} Critical, {stats['high']} High &nbsp;·&nbsp; "
                           f"{stats['breached']} risk-tolerance breaches", sub))
    story.append(Spacer(1, 6 * mm))

    head = ["IP / Host", "Vulnerability", "CVE", "CVSS", "Actual Risk", "Detected",
            "Target Fix", "Status", "Risk Tol.", "Owner"]
    data = [[Paragraph(h, cellb) for h in head]]
    for r in rows:
        data.append([
            Paragraph(_esc(r.get("ip_hostname", "")), cell),
            Paragraph(_esc(r.get("vulnerability", ""))[:140], cell),
            Paragraph(_esc(r.get("cve", "")), cell),
            Paragraph(_esc(r.get("cvss_score_disp", "")), cell),
            Paragraph(_esc(r.get("actual_risk_classification", "")), cell),
            Paragraph(_esc(r.get("detection_date_disp", "")), cell),
            Paragraph(_esc(r.get("target_fix_date", "")), cell),
            Paragraph(_esc(r.get("remediation_status", "")), cell),
            Paragraph(_esc(r.get("risk_tolerance_objective", "")), cell),
            Paragraph(_esc(r.get("asset_owner", "")), cell),
        ])
    col_widths = [26 * mm, 58 * mm, 28 * mm, 14 * mm, 20 * mm, 22 * mm, 22 * mm, 22 * mm, 20 * mm, 22 * mm]
    t = Table(data, colWidths=col_widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F4E78")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]),
    ]
    # colour the Actual Risk cell per row
    for i, r in enumerate(rows, start=1):
        c = RISK_COLORS.get(r.get("actual_risk_classification", ""), "#868e96")
        style.append(("TEXTCOLOR", (4, i), (4, i), colors.HexColor(c)))
        style.append(("FONTNAME", (4, i), (4, i), "Helvetica-Bold"))
        if r.get("risk_tolerance_objective") == "Breached":
            style.append(("TEXTCOLOR", (8, i), (8, i), colors.HexColor("#b00020")))
            style.append(("FONTNAME", (8, i), (8, i), "Helvetica-Bold"))
    t.setStyle(TableStyle(style))
    story.append(t)
    doc.build(story)
    bio.seek(0)
    return bio


def _esc(s):
    return (str(s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def build_engagement_report(ctx):
    """A single-engagement report as a self-contained printable HTML document.

    Includes the Rules of Engagement summary, every finding in the five-part
    format (Finding, Evidence, Impact, Recommendation, Limitation) and a
    limitations section. Returns a BytesIO ready to send as a file; the browser's
    Print to PDF turns it into a PDF with no extra dependency.

    ctx keys: engagement (mapping), in_scope (list of label strings),
    out_scope (list), contacts (list of mappings), findings (list of enriched
    finding mappings).
    """
    e = ctx["engagement"]
    html = io.BytesIO(_engagement_html(
        e, ctx.get("in_scope", []), ctx.get("out_scope", []),
        ctx.get("contacts", []), ctx.get("findings", []),
        ctx.get("scan_coverage", [])).encode("utf-8"))
    return html


def _row(label, value):
    value = _esc(value) if value else "<span style='color:#888'>Not set</span>"
    return f"<tr><th>{_esc(label)}</th><td>{value}</td></tr>"


def _engagement_html(e, in_scope, out_scope, contacts, findings, scan_coverage=None):
    def g(k):
        return e.get(k) if hasattr(e, "get") else e[k]

    contacts_html = "".join(
        f"<li><b>{_esc(c.get('name'))}</b>{(' · ' + _esc(c.get('role'))) if c.get('role') else ''}"
        f"{(' · ' + _esc(c.get('phone'))) if c.get('phone') else ''}"
        f"{(' · ' + _esc(c.get('side'))) if c.get('side') else ''}</li>"
        for c in contacts) or "<li style='color:#888'>None recorded</li>"

    in_html = ", ".join(_esc(s) for s in in_scope) or "<span style='color:#888'>None</span>"
    out_html = ", ".join(_esc(s) for s in out_scope) or "<span style='color:#888'>None</span>"

    window = f"{_esc(g('window_start') or '-')} to {_esc(g('window_end') or '-')}".replace("T", " ")
    closing = ""
    if g("status") == "Closed":
        note = f"<div style='margin-top:4px'>{_esc(g('closed_note'))}</div>" if g("closed_note") else ""
        closing = (f"<div class='closed'><b>Systems restored and testing stopped.</b> "
                   f"Recorded {_esc(g('closed_at'))}.{note}</div>")

    # Findings in the five-part format.
    find_blocks = []
    limitations = []
    for i, f in enumerate(findings, 1):
        vuln = _esc(f.get("vulnerability"))
        host = _esc(f.get("ip_hostname"))
        risk = _esc(f.get("actual_risk_classification") or "-")
        color = RISK_COLORS.get(f.get("actual_risk_classification", ""), "#868e96")
        lim = f.get("limitation") or ""
        if lim:
            limitations.append(f"<li><b>{vuln}</b> ({host}): {_esc(lim)}</li>")
        find_blocks.append(f"""
        <div class="finding">
          <h3>{i}. {vuln} <span class="host">{host}</span>
            <span class="risk" style="color:{color}">{risk}</span></h3>
          <table class="fparts">
            {_row('Finding', f.get('vulnerability'))}
            {_row('Evidence', f.get('evidence_observed'))}
            {_row('Impact', f.get('risk_statement'))}
            {_row('Recommendation', f.get('solution'))}
            {_row('Limitation', f.get('limitation'))}
          </table>
        </div>""")
    findings_html = "".join(find_blocks) or "<p style='color:#888'>No findings linked to this engagement.</p>"
    limitations_html = "".join(limitations) or "<li style='color:#888'>No per-finding limitations recorded.</li>"

    # Scan coverage: which stages ran, were skipped or blocked, per target.
    cov_blocks = []
    for cov in (scan_coverage or []):
        rows = "".join(
            f"<tr><td>{st['n']}. {_esc(st['name'])}</td><td>{_esc(st['status'])}</td>"
            f"<td>{_esc(st.get('engine') or '')}</td>"
            f"<td>{_esc((st.get('when') or '').replace('T', ' '))}</td>"
            f"<td>{_esc(st.get('detail') or '')}</td></tr>"
            for st in cov["stages"])
        cov_blocks.append(
            f"<h3 style='margin:10px 0 4px;font-size:14px'>{_esc(cov['target'])}</h3>"
            f"<table class='kv'><tr><th>Stage</th><th>Status</th><th>Engine</th>"
            f"<th>When</th><th>Detail</th></tr>{rows}</table>")
    coverage_html = "".join(cov_blocks) or "<p style='color:#888'>No scans recorded for this engagement.</p>"

    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Engagement report: {_esc(g('name'))}</title>
<style>
 body{{font-family:Arial,Helvetica,sans-serif;margin:24px;color:#1a1a1a;line-height:1.45}}
 h1{{color:#1F4E78;margin-bottom:2px}}
 h2{{color:#1F4E78;border-bottom:2px solid #1F4E78;padding-bottom:3px;margin-top:26px}}
 .sub{{color:#666;font-size:13px;margin-bottom:10px}}
 table.kv{{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0}}
 table.kv th{{text-align:left;width:210px;background:#eef2f7;padding:5px 8px;border:1px solid #d7dee8;vertical-align:top}}
 table.kv td{{padding:5px 8px;border:1px solid #d7dee8;vertical-align:top}}
 .closed{{background:#e8f5ec;border:1px solid #9bd3ad;padding:8px 10px;border-radius:5px;margin:8px 0;font-size:12px}}
 .finding{{border:1px solid #d7dee8;border-radius:6px;padding:4px 12px 10px;margin:10px 0;break-inside:avoid}}
 .finding h3{{margin:10px 0 4px;font-size:14px}}
 .finding .host{{color:#555;font-weight:normal;font-size:12px;margin-left:6px}}
 .finding .risk{{float:right;font-weight:bold}}
 table.fparts{{border-collapse:collapse;width:100%;font-size:12px}}
 table.fparts th{{text-align:left;width:150px;background:#f5f7fa;padding:5px 8px;border:1px solid #e2e8f0;vertical-align:top}}
 table.fparts td{{padding:5px 8px;border:1px solid #e2e8f0;vertical-align:top}}
 ul{{margin:6px 0;padding-left:20px}}
 @media print{{body{{margin:10mm}} .finding{{break-inside:avoid}}}}
</style></head><body>
<h1>Engagement report: {_esc(g('name'))}</h1>
<div class="sub">Status: {_esc(g('status'))} &nbsp;·&nbsp; Generated {date.today().strftime('%B %d, %Y')} &nbsp;·&nbsp; Use your browser's Print then Save as PDF.</div>
{closing}

<h2>Rules of Engagement</h2>
<table class="kv">
  {_row('Authorised by', g('approved_by'))}
  {_row('Approval date', g('approval_date'))}
  {_row('Approval reference', g('approval_ref'))}
  {_row('Goal', g('goal'))}
  <tr><th>In scope</th><td>{in_html}</td></tr>
  <tr><th>Out of scope</th><td>{out_html}</td></tr>
  {_row('Allowed techniques', g('allowed_techniques'))}
  {_row('Banned techniques', g('banned_techniques'))}
  <tr><th>Test window</th><td>{window}</td></tr>
  {_row('Allowed hours', g('allowed_hours'))}
  {_row('Blackout windows', g('blackout_windows'))}
  {_row('Tester source IPs', g('tester_ips'))}
  {_row('Test accounts', g('test_accounts'))}
  {_row('Stop condition', g('stop_condition'))}
  {_row('Abort procedure', g('abort_procedure'))}
  {_row('Critical finding handling', g('critical_handling'))}
  {_row('Data handling', g('data_handling'))}
  <tr><th>Emergency contacts</th><td><ul>{contacts_html}</ul></td></tr>
</table>

<h2>Scan coverage</h2>
{coverage_html}

<h2>Findings</h2>
{findings_html}

<h2>Limitations</h2>
<ul>{limitations_html}</ul>
</body></html>"""


def _build_html(rows, stats):
    trs = []
    for r in rows:
        color = RISK_COLORS.get(r.get("actual_risk_classification", ""), "#868e96")
        breach = "color:#b00020;font-weight:bold" if r.get("risk_tolerance_objective") == "Breached" else ""
        trs.append(f"""<tr>
            <td>{_esc(r.get('ip_hostname',''))}</td>
            <td>{_esc(r.get('vulnerability',''))}</td>
            <td>{_esc(r.get('cve',''))}</td>
            <td>{_esc(r.get('cvss_score_disp',''))}</td>
            <td style="color:{color};font-weight:bold">{_esc(r.get('actual_risk_classification',''))}</td>
            <td>{_esc(r.get('detection_date_disp',''))}</td>
            <td>{_esc(r.get('target_fix_date',''))}</td>
            <td>{_esc(r.get('remediation_status',''))}</td>
            <td style="{breach}">{_esc(r.get('risk_tolerance_objective',''))}</td>
            <td>{_esc(r.get('asset_owner',''))}</td></tr>""")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>VAPT Assessment Report</title>
<style>
 body{{font-family:Arial,Helvetica,sans-serif;margin:24px;color:#1a1a1a}}
 h1{{color:#1F4E78;margin-bottom:2px}}
 .sub{{color:#666;font-size:13px;margin-bottom:18px}}
 table{{border-collapse:collapse;width:100%;font-size:11px}}
 th{{background:#1F4E78;color:#fff;padding:6px;text-align:left}}
 td{{border:1px solid #ccc;padding:5px;vertical-align:top}}
 tr:nth-child(even) td{{background:#f5f7fa}}
 @media print{{body{{margin:8mm}}}}
</style></head><body>
<h1>Quarterly VAPT Assessment Report</h1>
<div class="sub">Generated {date.today().strftime('%B %d, %Y')} ·
 {stats['total']} findings · {stats['critical']} Critical, {stats['high']} High ·
 {stats['breached']} risk-tolerance breaches &nbsp;-&nbsp; <em>Use your browser's Print → Save as PDF.</em></div>
<table><thead><tr>
 <th>IP / Host</th><th>Vulnerability</th><th>CVE</th><th>CVSS</th><th>Actual Risk</th>
 <th>Detected</th><th>Target Fix</th><th>Status</th><th>Risk Tolerance</th><th>Owner</th>
</tr></thead><tbody>{''.join(trs)}</tbody></table>
</body></html>"""
