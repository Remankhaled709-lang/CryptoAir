"""Builds a real Word (.docx) boarding-pass ticket using only the Python standard library."""
import base64
import io
import zipfile
from xml.sax.saxutils import escape

NAVY = "0B1F3A"
AQUA = "1FB6C1"
GREY = "6B7785"
LIGHT = "F3F6F9"
GREEN = "1E9E6A"

W = 10466  # usable width in DXA (A4, 0.5in margins)
COLS = [3489, 3488, 3489]


def _e(v) -> str:
    return escape(str(v if v is not None else "—"))


def _run(text, size=22, bold=False, color="1A1F2B", font="Arial", spacing=None):
    rpr = f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>'
    if bold:
        rpr += "<w:b/>"
    rpr += f'<w:color w:val="{color}"/><w:sz w:val="{size}"/><w:szCs w:val="{size}"/>'
    if spacing:
        rpr += f'<w:spacing w:val="{spacing}"/>'
    return f'<w:r><w:rPr>{rpr}</w:rPr><w:t xml:space="preserve">{_e(text)}</w:t></w:r>'


def _p(runs, align="left", before=0, after=0):
    return (
        f'<w:p><w:pPr><w:spacing w:before="{before}" w:after="{after}"/>'
        f'<w:jc w:val="{align}"/></w:pPr>{runs}</w:p>'
    )


def _cell(width, content, fill=None, span=1, valign="center", borders="", margins=(120, 160, 120, 160)):
    tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
    if span > 1:
        tcpr += f'<w:gridSpan w:val="{span}"/>'
    if borders:
        tcpr += f"<w:tcBorders>{borders}</w:tcBorders>"
    if fill:
        tcpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
    t, r, b, l = margins
    tcpr += (
        f'<w:tcMar><w:top w:w="{t}" w:type="dxa"/><w:left w:w="{l}" w:type="dxa"/>'
        f'<w:bottom w:w="{b}" w:type="dxa"/><w:right w:w="{r}" w:type="dxa"/></w:tcMar>'
        f'<w:vAlign w:val="{valign}"/>'
    )
    return f"<w:tc><w:tcPr>{tcpr}</w:tcPr>{content}</w:tc>"


def _row(cells, height=None):
    trpr = '<w:cantSplit/>'
    if height:
        trpr += f'<w:trHeight w:val="{height}" w:hRule="atLeast"/>'
    return f"<w:tr><w:trPr>{trpr}</w:trPr>{''.join(cells)}</w:tr>"


def _field(label, value, color="1A1F2B"):
    return _p(_run(label, 15, True, GREY, spacing=20), after=40) + _p(_run(value, 26, True, color))


def _image(rid, cx, cy):
    return (
        '<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{cx}" cy="{cy}"/><wp:docPr id="1" name="QR Code"/>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:nvPicPr><pic:cNvPr id="0" name="qr.png"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic>'
        "</a:graphicData></a:graphic></wp:inline></w:drawing></w:r>"
    )


def _no_border(*sides):
    return "".join(f'<w:{s} w:val="nil"/>' for s in sides)


def build_ticket_docx(bp: dict, qr_png_b64: str = "") -> bytes:
    qr_png = b""
    if qr_png_b64:
        try:
            qr_png = base64.b64decode(qr_png_b64)
        except Exception:
            qr_png = b""

    status = bp.get("clearance_status") or "APPROVED"
    sig = bp.get("signature") or {}
    verified = bp.get("elgamal_verified", True)

    # ---- header band
    header = _row([
        _cell(COLS[0] + COLS[1],
              _p(_run("CRYPTOAIR", 40, True, "FFFFFF", spacing=40))
              + _p(_run("Smart Airport Portal", 17, False, "9FD8DE")),
              fill=NAVY, span=2, margins=(200, 200, 200, 240)),
        _cell(COLS[2],
              _p(_run("BOARDING PASS", 30, True, AQUA, spacing=30), align="right")
              + _p(_run("e-Gate Cleared", 17, False, "9FD8DE"), align="right"),
              fill=NAVY, margins=(200, 240, 200, 200)),
    ])

    # ---- route
    route = _row([
        _cell(COLS[0],
              _p(_run("FROM", 15, True, GREY, spacing=20), after=40)
              + _p(_run(bp.get("origin"), 34, True, NAVY)),
              margins=(260, 160, 200, 240)),
        _cell(COLS[1],
              _p(_run("FLIGHT", 15, True, GREY, spacing=20), align="center", after=40)
              + _p(_run(bp.get("flight_number"), 34, True, AQUA), align="center")
              + _p(_run("- - - - - - - >", 22, False, GREY), align="center"),
              margins=(260, 160, 200, 160)),
        _cell(COLS[2],
              _p(_run("TO", 15, True, GREY, spacing=20), align="right", after=40)
              + _p(_run(bp.get("destination"), 34, True, NAVY), align="right"),
              margins=(260, 240, 200, 160)),
    ])

    line = f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="E1E6EC"/>'
    info1 = _row([
        _cell(COLS[0], _field("PASSENGER", bp.get("passenger_name")), borders=line, margins=(160, 160, 160, 240)),
        _cell(COLS[1], _field("DEPARTURE DATE", bp.get("departure_date")), borders=line),
        _cell(COLS[2], _field("BOOKING REFERENCE", bp.get("booking_ref")), borders=line),
    ])
    info2 = _row([
        _cell(COLS[0], _field("PASSPORT NUMBER", bp.get("passport_number")), margins=(160, 160, 160, 240)),
        _cell(COLS[1], _field("BOARDING PASS ID", bp.get("boarding_pass_id")), ),
        _cell(COLS[2], _field("STATUS", status, GREEN)),
    ])

    # ---- perforation
    perf = _row([
        _cell(W, _p(_run("", 4)), span=3, fill=LIGHT,
              borders='<w:top w:val="dashed" w:sz="8" w:space="0" w:color="9AA5B1"/>',
              margins=(0, 0, 0, 0)),
    ], height=120)

    # ---- stub (QR + signature)
    if qr_png:
        qr_content = _p(_image("rIdQr", 1260000, 1260000), align="center")
        qr_content += _p(_run("Scan at boarding gate", 14, False, GREY), align="center", before=60)
    else:
        qr_content = _p(_run("QR code unavailable", 16, False, GREY), align="center")
    sig_line = "VERIFIED" if verified else "NOT VERIFIED"
    stub = _row([
        _cell(COLS[0], qr_content, fill=LIGHT, margins=(200, 160, 200, 240)),
        _cell(COLS[1] + COLS[2],
              _p(_run("DIGITAL SIGNATURE", 15, True, GREY, spacing=20), after=40)
              + _p(_run(sig_line, 24, True, GREEN if verified else "C0392B"), after=140)
              + _p(_run("ISSUED AT", 15, True, GREY, spacing=20), after=40)
              + _p(_run(bp.get("issued_at"), 22, True, NAVY), after=140)
              + _p(_run("Present this pass together with your passport at the boarding gate.", 17, False, GREY)),
              fill=LIGHT, span=2, margins=(200, 240, 200, 160)),
    ])

    sig_txt = f"Signature  R = {sig.get('R', '—')}   S = {sig.get('S', '—')}" if sig else ""
    foot = _row([
        _cell(W,
              _p(_run(sig_txt, 12, False, "8A94A3", font="Courier New"), align="center"),
              fill=LIGHT, span=3, margins=(40, 200, 160, 200)),
    ])

    outer = '<w:top w:val="single" w:sz="12" w:space="0" w:color="0B1F3A"/>' \
            '<w:left w:val="single" w:sz="12" w:space="0" w:color="0B1F3A"/>' \
            '<w:bottom w:val="single" w:sz="12" w:space="0" w:color="0B1F3A"/>' \
            '<w:right w:val="single" w:sz="12" w:space="0" w:color="0B1F3A"/>'
    grid = "".join(f'<w:gridCol w:w="{c}"/>' for c in COLS)
    table = (
        f'<w:tbl><w:tblPr><w:tblW w:w="{W}" w:type="dxa"/>'
        f"<w:tblBorders>{outer}</w:tblBorders><w:tblLayout w:type=\"fixed\"/>"
        '<w:tblCellMar><w:left w:w="0" w:type="dxa"/><w:right w:w="0" w:type="dxa"/></w:tblCellMar>'
        f"</w:tblPr><w:tblGrid>{grid}</w:tblGrid>"
        f"{header}{route}{info1}{info2}{perf}{stub}</w:tbl>"
    )

    body = (
        _p(_run("Electronic Boarding Pass", 18, False, GREY), after=120)
        + table
        + _p(_run("This pass was digitally signed by the airport and is valid for the flight shown only.", 14, False, GREY), before=160)
    )

    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        f"<w:body>{body}"
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="900" w:right="720" w:bottom="900" w:left="720" w:header="400" w:footer="400" w:gutter="0"/>'
        "</w:sectPr></w:body></w:document>"
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="png" ContentType="image/png"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>'
    )
    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + ('<Relationship Id="rIdQr" '
           'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
           'Target="media/qr.png"/>' if qr_png else "")
        + "</Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", document)
        z.writestr("word/_rels/document.xml.rels", doc_rels)
        if qr_png:
            z.writestr("word/media/qr.png", qr_png)
    return buf.getvalue()
