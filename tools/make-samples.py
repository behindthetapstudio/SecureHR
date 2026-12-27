"""Builds the sample HR documents in samples/ for an invented company, Hoysala Cycleworks (Mysuru).
Every name, number, account and ID here is made up for the demo.
    python3 tools/make-samples.py
Files are named <alias>--<category>.pdf; the app seeds them into private storage on first run.
"""
import glob, os
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

OUT = os.path.join(os.path.dirname(__file__), "..", "samples")
os.makedirs(OUT, exist_ok=True)

def find_font(name):
    hits = glob.glob(f"/usr/share/fonts/**/{name}", recursive=True) + glob.glob(f"/Library/Fonts/{name}")
    if not hits: raise SystemExit(f"Font {name} not found. Install DejaVu fonts (e.g. sudo apt install fonts-dejavu-core).")
    return hits[0]

pdfmetrics.registerFont(TTFont("DejaVu", find_font("DejaVuSans.ttf")))          # has the ₹ sign
pdfmetrics.registerFont(TTFont("DejaVu-Bold", find_font("DejaVuSans-Bold.ttf")))
ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontSize=19, fontName="DejaVu-Bold", spaceAfter=4)
SUB = ParagraphStyle("S", parent=ss["BodyText"], fontSize=9.5, fontName="DejaVu", textColor=colors.HexColor("#64748b"))
P = ParagraphStyle("P", parent=ss["BodyText"], fontSize=10.5, leading=15.5, fontName="DejaVu")

def rupees(n):
    s = str(n); head, tail = s[:-3], s[-3:]
    parts = []
    while len(head) > 2: parts.insert(0, head[-2:]); head = head[:-2]
    if head: parts.insert(0, head)
    return "₹" + ",".join(parts + [tail]) if parts else "₹" + tail

def doc(name, title, blocks):
    story = [Paragraph("Hoysala Cycleworks Pvt. Ltd. (an invented company)", SUB), Paragraph(title, H1), Spacer(1, 6)]
    for b in blocks:
        if isinstance(b, list):
            t = Table(b, hAlign="LEFT", colWidths=[70 * 2.83, 90 * 2.83])
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .5, colors.HexColor("#cbd5e1")),
                                   ("FONTNAME", (0, 0), (-1, -1), "DejaVu"), ("FONTSIZE", (0, 0), (-1, -1), 10),
                                   ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9"))]))
            story += [t, Spacer(1, 10)]
        else:
            story += [Paragraph(b, P), Spacer(1, 6)]
    SimpleDocTemplate(os.path.join(OUT, name), pagesize=A4, title=title, author="Hoysala Cycleworks (fictional)",
                      leftMargin=60, rightMargin=60, topMargin=56).build(story)
    print("wrote", name)

doc("sneha.iyer--offer-letter.pdf", "Offer of employment", [
    "12 June 2021", "Dear Sneha Iyer,",
    "We are delighted to offer you the position of <b>Software Engineer</b> in our Engineering team in Bengaluru, "
    "reporting to Rohan Mehta, Head of Engineering. Your joining date is 12 July 2021.",
    [["Position", "Software Engineer"], ["Location", "Bengaluru"], ["Annual CTC", rupees(1_650_000)], ["Probation", "6 months"]],
    "This letter is confidential. Please sign and return a copy by 20 June 2021.",
    "Warm regards,<br/>Ananya Gowda, HR Lead"])

for alias, name, title, salary in [("sneha.iyer", "Sneha Iyer", "Senior Software Engineer", 2_400_000),
                                    ("deepa.nair", "Deepa Nair", "Bike Technician", 660_000)]:
    monthly = salary // 12
    basic, hra = monthly * 40 // 100, monthly * 20 // 100
    pf = basic * 12 // 100
    doc(f"{alias}--payslip-november.pdf", "Payslip: November 2026", [
        [["Employee", name], ["Designation", title], ["Pay period", "1–30 November 2026"]],
        [["Basic", rupees(basic)], ["House rent allowance", rupees(hra)], ["Special allowance", rupees(monthly - basic - hra)],
         ["Gross", rupees(monthly)], ["Provident fund (12% of basic)", "−" + rupees(pf)], ["Net pay", rupees(monthly - pf)]],
        "Paid to the bank account on record on 30 November 2026. This payslip is computer generated."])
