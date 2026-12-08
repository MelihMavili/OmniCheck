"""
Table Formatter Module.
Formats Word document tables, control cards, script boxes, and proof images.
Ensures all text added to Word document paragraphs is 100% XML compatible.
"""

import os
import re
from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

def set_cell_background(cell, fill_hex: str):
    """Sets cell background color in docx table."""
    tcPr = cell._element.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill_hex)
    tcPr.append(shd)

def set_cell_margins(cell, top=100, bottom=100, left=150, right=150):
    """Sets inner padding margins for a table cell."""
    tcPr = cell._element.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for m, val in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        node = OxmlElement(f'w:{m}')
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)

def set_table_borders(table, color_hex="D0D0D0"):
    """Sets thin grey borders for a table."""
    tblPr = table._element.xpath('w:tblPr')
    if tblPr:
        tblBorders = OxmlElement('w:tblBorders')
        for border_name in ['top', 'left', 'bottom', 'right', 'insideH', 'insideV']:
            border = OxmlElement(f'w:{border_name}')
            border.set(qn('w:val'), 'single')
            border.set(qn('w:sz'), '4')
            border.set(qn('w:space'), '0')
            border.set(qn('w:color'), color_hex)
            tblBorders.append(border)
        tblPr[0].append(tblBorders)

def _clean_xml(s: str) -> str:
    """Removes invalid control characters not allowed in XML 1.0, preserving Unicode."""
    if s is None:
        return ""
    # Use \u and \U for proper Unicode boundaries instead of \x to prevent stripping Turkish characters
    return re.sub(r'[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]', '', str(s))

def add_control_table(
    doc: Document,
    control_code: str,
    title: str,
    impact: str,
    finding_detail: str,
    findings: str,
    recommendations: str,
    script_code: str = None,
    query_output: str = None,
    proof_image_path: str = None
):
    """Adds a 5-row standardized control table to the Word report."""
    p_header = doc.add_paragraph()
    p_header.paragraph_format.space_before = Pt(12)
    p_header.paragraph_format.space_after = Pt(4)
    run_code = p_header.add_run(f"Kontrol: {_clean_xml(control_code)}. {_clean_xml(title)}")
    run_code.font.bold = True
    run_code.font.name = 'Calibri'
    run_code.font.size = Pt(12)
    run_code.font.color.rgb = RGBColor(0x00, 0x33, 0x66)

    tbl = doc.add_table(rows=5, cols=2)
    tbl.alignment = WD_ALIGN_PARAGRAPH.CENTER
    tbl.autofit = False
    set_table_borders(tbl)

    rows_data = [
        ("Kontrol Adı", f"{control_code} - {title}"),
        ("Etkisi", impact),
        ("Bulgu Detay", finding_detail),
        ("Tespitler", findings),
        ("Öneriler", recommendations)
    ]

    for idx, (label, val) in enumerate(rows_data):
        row = tbl.rows[idx]
        lbl_cell, val_cell = row.cells[0], row.cells[1]

        lbl_p = lbl_cell.paragraphs[0]
        lbl_run = lbl_p.add_run(_clean_xml(label))
        lbl_run.font.bold = True
        lbl_run.font.name = 'Calibri'
        lbl_run.font.size = Pt(10)
        lbl_run.font.color.rgb = RGBColor(0x33, 0x33, 0x33)
        set_cell_background(lbl_cell, "F2F2F2")

        val_p = val_cell.paragraphs[0]
        val_run = val_p.add_run(_clean_xml(val))
        val_run.font.name = 'Calibri'
        val_run.font.size = Pt(10)
        val_run.font.color.rgb = RGBColor(0x33, 0x33, 0x33)

        lbl_cell.width = Inches(1.8)
        val_cell.width = Inches(4.7)

        set_cell_margins(lbl_cell, top=80, bottom=80, left=120, right=120)
        set_cell_margins(val_cell, top=80, bottom=80, left=120, right=120)

    # Add Script Code Box
    if script_code and script_code.strip():
        add_script_box(doc, script_code)

    # Add Proof Screenshot Image (or Output Box)
    if proof_image_path and os.path.exists(proof_image_path):
        p_img_lbl = doc.add_paragraph()
        p_img_lbl.paragraph_format.space_before = Pt(6)
        p_img_lbl.paragraph_format.space_after = Pt(2)
        r_lbl = p_img_lbl.add_run("📷 [Çıktı / Kanıt Ekran Görüntüsü]:")
        r_lbl.font.bold = True
        r_lbl.font.name = 'Calibri'
        r_lbl.font.size = Pt(10)
        r_lbl.font.color.rgb = RGBColor(0x00, 0x33, 0x66)

        p_img = doc.add_paragraph()
        p_img.paragraph_format.space_before = Pt(2)
        p_img.paragraph_format.space_after = Pt(12)
        p_img.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_img.add_run().add_picture(proof_image_path, width=Inches(6.3))
    elif query_output and query_output.strip():
        add_output_box(doc, query_output)

    p_space = doc.add_paragraph()
    p_space.paragraph_format.space_before = Pt(0)
    p_space.paragraph_format.space_after = Pt(8)

def add_script_box(doc: Document, script_code: str):
    """Adds a formatted T-SQL or PowerShell code block to the report."""
    p_lbl = doc.add_paragraph()
    p_lbl.paragraph_format.space_before = Pt(6)
    p_lbl.paragraph_format.space_after = Pt(2)
    r_lbl = p_lbl.add_run("💻 [Kontrol Scripti / Sorgu Kodu]:")
    r_lbl.font.bold = True
    r_lbl.font.name = 'Calibri'
    r_lbl.font.size = Pt(10)
    r_lbl.font.color.rgb = RGBColor(0x00, 0x33, 0x66)

    tbl_script = doc.add_table(rows=1, cols=1)
    tbl_script.alignment = WD_ALIGN_PARAGRAPH.CENTER
    tbl_script.autofit = False
    s_cell = tbl_script.rows[0].cells[0]
    s_cell.width = Inches(6.5)

    set_cell_background(s_cell, "F2F4F7")
    set_cell_margins(s_cell, top=100, bottom=100, left=150, right=150)

    s_p = s_cell.paragraphs[0]
    s_run = s_p.add_run(_clean_xml(script_code.strip()))
    s_run.font.name = 'Consolas'
    s_run.font.size = Pt(9.5)
    s_run.font.color.rgb = RGBColor(0x1F, 0x24, 0x21)

def add_output_box(doc: Document, output_text: str):
    """Fallback text box for query output proof."""
    p_out = doc.add_paragraph()
    p_out.paragraph_format.space_before = Pt(4)
    p_out.paragraph_format.space_after = Pt(4)

    tbl_out = doc.add_table(rows=1, cols=1)
    tbl_out.alignment = WD_ALIGN_PARAGRAPH.CENTER
    tbl_out.autofit = False
    o_cell = tbl_out.rows[0].cells[0]
    o_cell.width = Inches(6.5)

    set_cell_background(o_cell, "EBF3FA")
    set_cell_margins(o_cell, top=100, bottom=100, left=150, right=150)

    o_p = o_cell.paragraphs[0]
    r_hdr = o_p.add_run("[Çıktı / Kanıt Verisi]:\n")
    r_hdr.font.bold = True
    r_hdr.font.name = 'Calibri'
    r_hdr.font.size = Pt(9.5)

    r_txt = o_p.add_run(_clean_xml(output_text.strip()))
    r_txt.font.name = 'Consolas'
    r_txt.font.size = Pt(9)
    r_txt.font.color.rgb = RGBColor(0x22, 0x22, 0x22)
