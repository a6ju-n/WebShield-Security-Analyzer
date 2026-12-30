"""Owner-authorized downloadable PDF, using ReportLab when installed."""
from io import BytesIO
from xml.sax.saxutils import escape


def create_pdf(scan):
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

    buffer = BytesIO()
    styles = getSampleStyleSheet()
    story = []
    result = scan["result"]

    def paragraph(value, style="BodyText"):
        story.append(Paragraph(escape(str(value)), styles[style]))
        story.append(Spacer(1, 7))

    paragraph("WebShield | Security Assessment", "Title")
    paragraph(f"Report #{scan['id']}  |  {scan['created_at']}")
    paragraph(f"Website: {result.get('url', '')}")
    paragraph(f"Security score: {result.get('score', 'Unavailable')}/100")
    paragraph(f"Overall risk: {result.get('risk', 'Unavailable')}")
    phish = result.get("phishing", {})
    paragraph(f"Rule-based phishing indicator score: {phish.get('score', 'Unavailable')}/100")
    for status, title in [("fail", "Failed checks"), ("warn", "Warnings"), ("pass", "Passed checks")]:
        paragraph(title, "Heading2")
        checks = [c for c in result.get("checks", []) if c.get("status") == status]
        if not checks:
            paragraph("None recorded.")
        for check in checks:
            paragraph(check.get("name"), "Heading3")
            paragraph(check.get("detail", ""))
            if check.get("fix"):
                paragraph("Recommendation: " + check["fix"])
    paragraph("Phishing indicators", "Heading2")
    for indicator in phish.get("indicators", []):
        if indicator.get("status") != "pass":
            paragraph(f"{indicator.get('name')}: {indicator.get('detail')}")
    for detail in result.get("configuration", []):
        paragraph(detail)
    if result.get("explanation"):
        paragraph("Guidance | " + result["explanation"]["method"], "Heading2")
        paragraph(result["explanation"]["text"])
    paragraph("Limitations", "Heading2")
    paragraph("Passive assessment only. Results reflect observations at the time of scanning. "
              "Neither a high security score nor low phishing indicator score guarantees safety.")

    def page(canvas, doc):
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.HexColor("#52616b"))
        canvas.drawString(42, 28, "WebShield | Private assessment")
        canvas.drawRightString(A4[0] - 42, 28, f"Page {doc.page}")

    SimpleDocTemplate(buffer, pagesize=A4, title="WebShield Security Assessment").build(
        story, onFirstPage=page, onLaterPages=page)
    return buffer.getvalue()
