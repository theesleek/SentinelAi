import os
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from backend.app.models import IncidentReport

# Output directory for generated reports
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
REPORTS_DIR = os.getenv(
    "SENTINEL_REPORTS_DIR",
    os.path.join(_PROJECT_ROOT, "reports_output")
)

def ensure_reports_dir():
    if not os.path.exists(REPORTS_DIR):
        os.makedirs(REPORTS_DIR)

def build_pdf(report: IncidentReport) -> str:
    ensure_reports_dir()
    
    # Safely generate filename based strictly on report_id to avoid path traversal
    safe_filename = os.path.basename(report.report_id) + ".pdf"
    filepath = os.path.join(REPORTS_DIR, safe_filename)
    
    doc = SimpleDocTemplate(filepath, pagesize=letter,
                            rightMargin=72, leftMargin=72,
                            topMargin=72, bottomMargin=18)
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        name='TitleStyle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.darkblue,
        spaceAfter=14
    )
    heading_style = ParagraphStyle(
        name='HeadingStyle',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.black,
        spaceAfter=10,
        spaceBefore=15
    )
    normal_style = styles["Normal"]
    
    elements = []
    
    # Title & Header
    elements.append(Paragraph(f"SentinelAI X Incident Report", title_style))
    safe = lambda value: escape(str(value))
    elements.append(Paragraph(f"<b>Report ID:</b> {safe(report.report_id)}", normal_style))
    elements.append(Paragraph(f"<b>Generated At:</b> {safe(report.generated_at.strftime('%Y-%m-%d %H:%M:%S'))} UTC", normal_style))
    elements.append(Spacer(1, 12))
    
    # Metadata Table
    data = [
        ["Alert ID", safe(report.alert_id)],
        ["Primary Entity", safe(report.primary_entity)],
        ["Severity", safe(report.severity)],
        ["Risk Score", safe(f"{report.risk_score:.2f}")]
    ]
    t = Table(data, colWidths=[150, 300])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (0,-1), colors.lightgrey),
        ('TEXTCOLOR', (0,0), (-1,-1), colors.black),
        ('ALIGN', (0,0), (-1,-1), 'LEFT'),
        ('FONTNAME', (0,0), (-1,-1), 'Helvetica'),
        ('FONTSIZE', (0,0), (-1,-1), 10),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('GRID', (0,0), (-1,-1), 1, colors.black)
    ]))
    elements.append(t)
    elements.append(Spacer(1, 20))
    
    # Executive Summary
    elements.append(Paragraph("Executive Summary", heading_style))
    elements.append(Paragraph(safe(report.executive_summary), normal_style))
    
    # Findings
    def add_section(title, lines):
        if lines:
            elements.append(Paragraph(title, heading_style))
            for line in lines:
                elements.append(Paragraph(f"• {safe(line)}", normal_style))
    
    add_section("Detection Findings", report.detection_findings)
    add_section("Behavioral Findings", report.behavioral_findings)
    add_section("Risk Analysis", report.risk_analysis)
    
    # Attack Graph
    elements.append(Paragraph("Attack Graph Context", heading_style))
    if not report.attack_graph_findings:
        elements.append(Paragraph("No relevant graph information was available.", normal_style))
    else:
        for finding in report.attack_graph_findings:
            elements.append(Paragraph(f"• {safe(finding)}", normal_style))
            
    # Explainability
    add_section("Explainability Findings", report.explainability_findings)
    
    # Timeline
    elements.append(Paragraph("Incident Timeline", heading_style))
    if not report.timeline:
        elements.append(Paragraph("No timeline events found.", normal_style))
    else:
        tl_data = [["Time (UTC)", "Type", "Description"]]
        for t_evt in report.timeline:
            tl_data.append([
                safe(t_evt.timestamp.strftime('%Y-%m-%d %H:%M:%S')),
                safe(t_evt.event_type),
                safe(t_evt.description)
            ])
        tl_t = Table(tl_data, colWidths=[110, 80, 260])
        tl_t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.darkblue),
            ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('GRID', (0,0), (-1,-1), 1, colors.black)
        ]))
        elements.append(tl_t)
        
    # Response Actions
    elements.append(Paragraph("Response Actions", heading_style))
    if not report.response_actions:
        elements.append(Paragraph("No response actions recorded.", normal_style))
    else:
        for act in report.response_actions:
            elements.append(Paragraph(
                f"<b>{safe(act['action_type'])}</b> - Status: {safe(act['status'])} (Simulated: {safe(act['simulated'])})",
                normal_style
            ))
            elements.append(Paragraph(f"<i>Target:</i> {safe(act['target_entity'])}", normal_style))
            elements.append(Paragraph(f"<i>Reason:</i> {safe(act['reason'])}", normal_style))
            elements.append(Spacer(1, 5))
            
    # Limitations
    add_section("Limitations & Context", report.limitations)
    
    # Build
    doc.build(elements)
    return filepath
