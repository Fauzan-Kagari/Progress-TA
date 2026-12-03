# -*- coding: utf-8 -*-
"""Build slides 3-13 into PPT Bimbingan - Lengkap.pptx (slides 1-2 preserved).
Plain-Indonesian, presenter-friendly visual design with 100% verified ground-truth numbers.
Canvas: 20 x 11.25 in (16:9). Navy decor band starts at x = 18.875 in."""
import copy, os
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR, MSO_AUTO_SIZE
from pptx.enum.dml import MSO_LINE_DASH_STYLE
from pptx.oxml.ns import qn
from lxml import etree

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(BASE, "PPT Bimbingan.pptx")
OUT = os.path.join(BASE, "PPT Bimbingan - Final Clean.pptx")
CH = os.path.join(BASE, "slide_assets", "charts_v2")
SOC_IMG = os.path.join(BASE, "SOC_Dashboard_Preview.jpg")
M3V3_CHART = os.path.join(BASE, "results_m3_v3", "m3_v3_cross_dataset_comparison.png")

NAVY = "303870"; SLATE = "525C91"; CREAM = "F4EDE2"; SOFT = "ECE3D3"; SOFT2 = "F8F4EC"; WHITE = "FFFFFF"
BRICK = "C84B31"; AMBER = "D9822B"; TEAL = "1D6F63"; LINE = "D8CFBE"; PALE = "C9CDE6"; SAND = "E8DECB"
AMBER_L = "F2C38F"; TEAL_L = "8FD3C5"; TEAL_BG = "DCEBE8"; BRICK_BG = "F6DED8"; AMBER_BG = "FBEBD9"
BLUE_BG = "E8EEF9"; BLUE_LN = "3B6EA5"; GREEN_BG = "EBF5F2"; LAV_BG = "F5F3FA"; LAV_LN = "8E7CC3"
FONT = "Arial"; MONO = "Consolas"
L, R = 1.12, 17.80
CW = R - L

def rgb(h):
    return RGBColor.from_string(h)

ALIGN = {"l": PP_ALIGN.LEFT, "c": PP_ALIGN.CENTER, "r": PP_ALIGN.RIGHT}
ANCH = {"t": MSO_ANCHOR.TOP, "m": MSO_ANCHOR.MIDDLE, "b": MSO_ANCHOR.BOTTOM}

def fill_tf(tf, paras, size=16, color=NAVY, bold=False, align="l", font=FONT, ls=None, sa=0, italic=False):
    if isinstance(paras, str):
        paras = [paras]
    for i, p in enumerate(paras):
        para = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        para.alignment = ALIGN[align]
        if ls:
            para.line_spacing = ls
        para.space_after = Pt(sa)
        para.space_before = Pt(0)
        runs = [p] if isinstance(p, (str, tuple)) else p
        for r in runs:
            if isinstance(r, str):
                r = (r, {})
            text, o = r
            run = para.add_run()
            run.text = text
            f = run.font
            f.name = o.get("font", font)
            f.size = Pt(o.get("size", size))
            f.bold = o.get("bold", bold)
            f.italic = o.get("italic", italic)
            f.color.rgb = rgb(o.get("color", color))

def txt(sl, x, y, w, h, paras, size=16, color=NAVY, bold=False, align="l", anchor="t", font=FONT, ls=None, sa=0, wrap=True):
    tb = sl.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = wrap
    tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = ANCH[anchor]
    fill_tf(tf, paras, size, color, bold, align, font, ls, sa)
    return tb

def box(sl, x, y, w, h, fill=None, line=None, lw=1.0, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.12, dash=False,
        text=None, size=14, color=NAVY, bold=False, align="c", anchor="m", inset=0.08, font=FONT, ls=None):
    s = sl.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = min(0.5, radius / min(w, h))
    if fill:
        s.fill.solid(); s.fill.fore_color.rgb = rgb(fill)
    else:
        s.fill.background()
    if line:
        s.line.color.rgb = rgb(line); s.line.width = Pt(lw)
        if dash:
            s.line.dash_style = MSO_LINE_DASH_STYLE.DASH
    else:
        s.line.fill.background()
    s.shadow.inherit = False
    tf = s.text_frame
    tf.word_wrap = True
    tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.margin_left = tf.margin_right = Inches(inset)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    tf.vertical_anchor = ANCH[anchor]
    if text is not None:
        fill_tf(tf, text, size, color, bold, align, font, ls)
    return s

def cylinder(sl, x, y, w, h, fill=BLUE_BG, line=BLUE_LN, text=None, size=12, color=NAVY, bold=True):
    s = sl.shapes.add_shape(MSO_SHAPE.CAN, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid(); s.fill.fore_color.rgb = rgb(fill)
    s.line.color.rgb = rgb(line); s.line.width = Pt(1.5)
    s.shadow.inherit = False
    tf = s.text_frame; tf.word_wrap = True; tf.auto_size = MSO_AUTO_SIZE.NONE
    tf.margin_left = tf.margin_right = Inches(0.08)
    tf.margin_top = Inches(0.18); tf.margin_bottom = Inches(0.04)
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    if text is not None:
        fill_tf(tf, text, size, color, bold, "c", FONT)
    return s

def circle(sl, x, y, d, fill, text=None, size=14, color=WHITE, bold=True, line=None, lw=1.5):
    return box(sl, x, y, d, d, fill=fill, line=line, lw=lw, shape=MSO_SHAPE.OVAL, text=text, size=size,
               color=color, bold=bold, inset=0)

def arrow(sl, x1, y1, x2, y2, color=NAVY, w=1.75, dash=False, head=True):
    c = sl.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = rgb(color)
    c.line.width = Pt(w)
    if dash:
        c.line.dash_style = MSO_LINE_DASH_STYLE.DASH
    ln = c.line._get_or_add_ln()
    if head:
        te = etree.SubElement(ln, qn("a:tailEnd"))
        te.set("type", "triangle"); te.set("w", "med"); te.set("len", "med")
    return c

def card(sl, x, y, w, h, fill=WHITE, line=LINE, lw=1.0, radius=0.14, dash=False):
    return box(sl, x, y, w, h, fill=fill, line=line, lw=lw, radius=radius, dash=dash)

def header_card(sl, x, y, w, h, color, hh=0.8, line=None, radius=0.14):
    card(sl, x, y, w, h, fill=WHITE, line=line or color, lw=1.5, radius=radius)
    box(sl, x, y, w, hh, fill=color, radius=radius)
    box(sl, x, y + hh / 2, w, hh / 2, fill=color, shape=MSO_SHAPE.RECTANGLE)

def pic(sl, path, x, y, w, h=None):
    if h is None:
        return sl.shapes.add_picture(path, Inches(x), Inches(y), width=Inches(w))
    return sl.shapes.add_picture(path, Inches(x), Inches(y), width=Inches(w), height=Inches(h))

def header(sl, eyebrow, title, subtitle):
    txt(sl, L, 0.79, CW, 0.32, eyebrow, size=16.5, color=SLATE, bold=True)
    txt(sl, L, 1.14, CW, 0.8, title, size=44, color=NAVY, bold=True)
    txt(sl, L, 2.02, CW, 0.4, subtitle, size=18.5, color=NAVY)

def notes(sl, text):
    sl.notes_slide.notes_text_frame.text = text

def label(sl, x, y, w, text, size=13, color=SLATE, h=0.3, align="l"):
    return txt(sl, x, y, w, h, text, size=size, color=color, bold=True, align=align)

# =====================================================================
prs = Presentation(SRC)
slides = list(prs.slides)
assert len(slides) >= 12, "expected 12 slides (2 done + 10 placeholders)"

for s in slides[2:12]:
    grp = None
    for shp in list(s.shapes):
        if grp is None and shp.shape_type == 6 and shp.left > Inches(17):
            grp = shp
            continue
        shp._element.getparent().remove(shp._element)

template = slides[2]
for _ in range(2):
    ns = prs.slides.add_slide(prs.slide_layouts[6])
    for ph in list(ns.placeholders):
        ph._element.getparent().remove(ph._element)
    ns._element.cSld.insert(0, copy.deepcopy(template._element.cSld.bg))
    ns.shapes._spTree.append(copy.deepcopy([sh for sh in template.shapes][0]._element))
S = list(prs.slides)

# =====================================================================
# SLIDE 3 — Latar Belakang & Rumusan Masalah (Minimalist & Clean)
sl = S[2]
header(sl, "BAGIAN 1  |  LATAR BELAKANG & RUMUSAN MASALAH", "Mengapa Hybrid WAF Diperlukan di Rolepath?",
       "WAF standar mudah dikelabui scanner yang menyamar — serangan harus diputus sejak tahap pertama.")
# kill chain (cleaner)
card(sl, L, 2.85, CW, 1.95, line=NAVY, lw=1.5)
label(sl, L + 0.3, 3.0, 9, "CYBER KILL CHAIN — PUTUS SERANGAN DI TAHAP 1", size=13, color=NAVY)
y0 = 3.48; hh = 1.1
box(sl, 1.42, y0, 3.2, hh, fill=NAVY, line=BRICK, lw=2.5, radius=0.12, anchor="m", align="l", inset=0.22,
    text=[("TAHAP 1", {"size": 11, "bold": True, "color": PALE}),
          ("Reconnaissance", {"size": 20, "bold": True, "color": WHITE}),
          ("Scanning otomatis", {"size": 12.5, "color": SAND})])
box(sl, 2.95, y0 - 0.16, 1.55, 0.3, fill=BRICK, radius=0.15, text="PUTUS DI SINI", size=10, color=WHITE, bold=True)
circle(sl, 5.1, 3.58, 0.55, BRICK, "✕", size=18)
txt(sl, 4.72, 4.18, 1.3, 0.38, ["BLOKIR", "HYBRID WAF"], size=9.5, color=BRICK, bold=True, align="c")
stages = [("TAHAP 2", "Weaponization"), ("TAHAP 3", "Delivery"),
          ("TAHAP 4", "Exploitation"), ("TAHAP 5", "Impact")]
sx = 6.12; sw = 2.47
for i, (t, n) in enumerate(stages):
    x = sx + i * (sw + 0.5)
    last = i == 3
    box(sl, x, y0, sw, hh, fill="FBEFEA" if last else SOFT2, line=BRICK if last else "A4A9C8", lw=1.25, dash=True,
        radius=0.12, align="c", inset=0.12,
        text=[(t, {"size": 11, "bold": True, "color": SLATE}), (n, {"size": 17, "bold": True, "color": BRICK if last else SLATE})])
    if i < 3:
        arrow(sl, x + sw + 0.1, y0 + hh / 2, x + sw + 0.4, y0 + hh / 2, color="A4A9C8", w=1.5)
# Clean chart card (no crowded bottom box)
card(sl, L, 5.05, 9.75, 5.5, line=NAVY, lw=1.5)
txt(sl, L + 0.32, 5.25, 9.1, 0.42, "Seberapa Banyak Serangan Scanning Tertangkap?", size=19, bold=True)
pic(sl, os.path.join(CH, "s03_simple.png"), L + 0.22, 6.05, 9.3, 3.55)
txt(sl, L + 0.32, 9.85, 9.1, 0.45, "Saat scanner ganti browser & melambat, WAF standar banyak meloloskan serangan.", size=13.5, color=SLATE, bold=True)
# Clean 5 rumusan masalah (single-line bold titles!)
rx = 11.12; rw = 6.68
box(sl, rx, 5.05, rw, 0.68, fill=NAVY, radius=0.12, align="l", inset=0.25,
    text=[[("5 RUMUSAN MASALAH", {"size": 16, "bold": True, "color": CREAM})]])
rms = ["Arsitektur Hybrid 4 Lapisan",
       "Pemilihan 14 Ciri dari Log HTTP",
       "Akurasi Hybrid WAF vs WAF Standar",
       "Kecepatan Deteksi Dini (TTD)",
       "Dampak ke Kecepatan Rolepath"]
for i, t in enumerate(rms):
    y = 5.92 + i * 0.94
    card(sl, rx, y, rw, 0.78, fill=WHITE, line=LINE, radius=0.12)
    circle(sl, rx + 0.2, y + 0.14, 0.5, NAVY, str(i + 1), size=16)
    txt(sl, rx + 0.92, y, rw - 1.1, 0.78, t, size=16.5, bold=True, anchor="m")
notes(sl, "CONTEKAN BICARA SLIDE 3:\n"
      "Bapak, sebelum hacker bisa mencuri data di Rolepath, tahap pertama yang mereka lakukan adalah scanning (mencari celah "
      "memakai alat seperti sqlmap, Nikto, atau ZAP). Kalau kita bisa memblokir mereka di Tahap 1 ini, serangan inti tidak akan sempat terjadi.\n"
      "Masalahnya, dari hasil uji kami, WAF standar saja mudah dilewati. Jika hanya mengandalkan deteksi nama scanner (Rule 913), "
      "hanya 16,67% serangan yang tertangkap—begitu nama scanner diganti jadi nama browser biasa, deteksinya langsung 0%. "
      "Meskipun semua aturan WAF (CRS) dinyalakan, masih ada 2.707 potongan data yang lolos (tertangkap 83,87%) karena scanner berjalan pelan.\n"
      "Dengan Hybrid WAF usulan kami, 100% serangan tertangkap tanpa salah blokir. Dari masalah inilah muncul 5 rumusan masalah di kanan.")

# =====================================================================
# SLIDE 4 — Batasan Masalah (Unchanged — already approved & clean)
sl = S[3]
header(sl, "BAGIAN 1  |  BATASAN MASALAH (PROPOSAL #1–#8)", "Batasan Masalah & Fokus Penelitian",
       "Cakupan dikunci agar hasil terukur, aman, dan dapat direplikasi.")
cw2 = (CW - 0.4) / 2
cols = [(L, TEAL, TEAL_BG, "✓", "DI DALAM CAKUPAN",
         [("Rolepath di staging terisolasi", "Laravel · bukan server produksi"),
          ("Scanning tahap reconnaissance", "sqlmap · Nikto · OWASP ZAP"),
          ("ModSecurity + OWASP CRS", "Layer aturan · Scanner Detection"),
          ("Random Forest saja", "Klasifikasi per jendela request IP"),
          ("Aksi otomatis", "Log, alert, blokir sementara IP")]),
        (L + cw2 + 0.4, BRICK, BRICK_BG, "✕", "DI LUAR CAKUPAN",
         [("Server produksi", "Pengguna nyata Hostinger"),
          ("Data live attack", "Serangan nyata dari internet"),
          ("Algoritma ML lain", "Tidak dibandingkan"),
          ("Serangan adversarial", "Pengelabuan model Random Forest"),
          ("Mitigasi lanjutan", "Tarpit · honeypot · deception")])]
for (x, c, bg, ic, title, items) in cols:
    header_card(sl, x, 2.85, cw2, 5.6, c, hh=0.8)
    circle(sl, x + 0.3, 3.0, 0.5, WHITE, ic, size=16, color=c)
    txt(sl, x + 1.0, 2.85, cw2 - 1.2, 0.8, title, size=19, color=WHITE, bold=True, anchor="m")
    for i, (k, d) in enumerate(items):
        y = 3.95 + i * 0.88
        circle(sl, x + 0.38, y + 0.12, 0.46, bg, ic, size=14, color=c)
        txt(sl, x + 1.1, y + 0.02, cw2 - 1.4, 0.36, k, size=17, bold=True)
        txt(sl, x + 1.1, y + 0.4, cw2 - 1.4, 0.3, d, size=13.5, color=SLATE)
box(sl, L, 8.75, CW, 1.8, fill=NAVY, radius=0.16)
circle(sl, L + 0.4, 9.27, 0.76, TEAL, "✓", size=24, color=WHITE)
txt(sl, L + 1.45, 9.0, 10.2, 0.32, "PEMBARUAN REVISI BIMBINGAN 1  ·  DATASET SEKUNDER & DASHBOARD SOC", size=13, color=TEAL_L, bold=True)
txt(sl, L + 1.45, 9.38, 10.2, 1.0,
    [[("Menindaklanjuti arahan Pembimbing: ", {}),
      ("(1) Ditambahkan validasi dataset sekunder internet ", {"bold": True, "color": WHITE}),
      ("(AIT Log Data Set V2 & CSIC 2010), dan ", {}),
      ("(2) Dashboard SIEM ditingkatkan menjadi SOC War-Room.", {"bold": True, "color": WHITE})]],
    size=15, color=SAND, ls=1.15)
box(sl, R - 0.35 - 4.3, 9.25, 4.3, 0.8, fill=CREAM, radius=0.4,
    text=[("Status Revisi:", {"size": 12, "color": SLATE, "bold": True}),
          ("Sudah Diimplementasikan ✓", {"size": 14.5, "bold": True, "color": TEAL})])
notes(sl, "CONTEKAN BICARA SLIDE 4:\n"
      "Agar pengujian aman, seluruh simulasi serangan hanya dijalankan di server staging terisolasi, bukan di server produksi "
      "Hostinger. Kami fokus pada 3 tool scanning (sqlmap, Nikto, ZAP), ModSecurity + CRS, dan 1 algoritma ML yaitu Random Forest.\n"
      "Satu hal yang ingin kami sampaikan secara terbuka: di M4 kami menambahkan Dashboard SIEM sebagai alat bantu visualisasi "
      "dan demo, padahal Batasan #8 proposal menyebut dashboard di luar cakupan. Mohon arahan Bapak apakah redaksi Batasan #8 perlu disesuaikan di laporan akhir.")

# =====================================================================
# SLIDE 5 — Arsitektur Hybrid WAF (EXACT Figma Layout!)
sl = S[4]
header(sl, "BAGIAN 2  |  RANCANGAN SISTEM (RUMUSAN MASALAH 1)", "Arsitektur Sistem Hybrid WAF (4 Lapisan)",
       "Alur sederhana: request diperiksa cepat oleh ModSecurity, sementara AI menganalisis log secara terpisah.")

# 1. Left green zone: Klien dan Traffic
card(sl, L, 3.05, 2.55, 4.45, fill=GREEN_BG, line=TEAL, lw=1.25, dash=True, radius=0.14)
box(sl, L + 0.18, 2.88, 1.85, 0.34, fill=TEAL, radius=0.17, text="Klien & Traffic", size=11.5, color=WHITE, bold=True)
box(sl, L + 0.22, 3.55, 2.1, 1.25, fill=WHITE, line=TEAL, lw=1.75, radius=0.5,
    text=[("Pengguna Normal", {"size": 13, "bold": True, "color": NAVY}), ("& Bot Sah", {"size": 12, "color": TEAL, "bold": True})])
box(sl, L + 0.22, 5.6, 2.1, 1.25, fill=BRICK_BG, line=BRICK, lw=1.75, radius=0.5,
    text=[("Scanner", {"size": 13.5, "bold": True, "color": BRICK}), ("sqlmap · Nikto · ZAP", {"size": 11, "color": NAVY})])

# 2. Nginx Reverse Proxy
nx = 4.55; ny = 3.55; nw = 1.85; nh = 1.25
box(sl, nx, ny, nw, nh, fill=WHITE, line=NAVY, lw=2.0, radius=0.14,
    text=[("Nginx Reverse", {"size": 13, "bold": True}), ("Proxy", {"size": 13, "bold": True}), ("(Cek Blocklist)", {"size": 11, "color": SLATE})])
# Arrows from clients to Nginx
arrow(sl, L + 2.34, 4.17, nx - 0.04, 4.17, color=NAVY, w=1.75)
txt(sl, L + 2.35, 3.82, 1.05, 0.3, "HTTP Req", size=10.5, color=SLATE, bold=True, align="c")
# Scanner arrow up to HTTP Req line
arrow(sl, L + 2.34, 6.22, 4.15, 6.22, color=BRICK, w=1.75, head=False)
arrow(sl, 4.15, 6.22, 4.15, 4.17, color=BRICK, w=1.75, head=False)
box(sl, 3.62, 5.15, 1.06, 0.55, fill=CREAM, radius=0.08, text=["HTTP Scan", "(4 Variasi)"], size=9.5, color=BRICK, bold=True)

# 3. Central main container: Lapisan Inline & ML Asinkron
mx = 7.2; my = 3.05; mw = 7.75; mh = 5.45
card(sl, mx, my, mw, mh, fill=LAV_BG, line=LAV_LN, lw=1.25, radius=0.16)
box(sl, mx + 0.2, my - 0.17, 3.3, 0.34, fill=NAVY, radius=0.17, text="Lapisan Inline & ML Asinkron", size=11.5, color=WHITE, bold=True)

# Arrow Nginx -> ModSecurity
msx = 7.55; msy = 3.55; msw = 1.95; msh = 1.25
arrow(sl, nx + nw + 0.03, 4.17, msx - 0.04, 4.17, color=NAVY, w=1.75)
txt(sl, nx + nw + 0.02, 3.82, msx - (nx + nw) - 0.04, 0.3, "Filter Inline", size=10.5, color=NAVY, bold=True, align="c")

# ModSecurity box
box(sl, msx, msy, msw, msh, fill=NAVY, radius=0.14,
    text=[("ModSecurity v3", {"size": 13.5, "bold": True, "color": WHITE}), ("+ OWASP CRS", {"size": 12.5, "color": PALE, "bold": True})])

# Rolepath box
rpx = 12.15; rpy = 3.55; rpw = 2.4; rph = 1.25
box(sl, rpx, rpy, rpw, rph, fill=WHITE, line=TEAL, lw=2.0, radius=0.14,
    text=[("Rolepath", {"size": 15, "bold": True, "color": NAVY}), ("(Laravel Staging)", {"size": 11.5, "color": TEAL, "bold": True})])
arrow(sl, msx + msw + 0.04, 4.17, rpx - 0.04, 4.17, color=TEAL, w=2.0)
txt(sl, msx + msw + 0.1, 3.82, rpx - (msx + msw) - 0.2, 0.3, "Lolos CRS", size=11, color=TEAL, bold=True, align="c")

# Parser & Sliding Window box
pwx = 9.5; pwy = 5.45; pww = 2.05; pwh = 1.2
box(sl, pwx, pwy, pww, pwh, fill=WHITE, line=NAVY, lw=1.75, radius=0.14,
    text=[("Parser & Sliding", {"size": 12.5, "bold": True}), ("Window (15 Req)", {"size": 12, "color": SLATE, "bold": True})])

# Random Forest box
rfx = 12.35; rfy = 5.45; rfw = 2.2; rfh = 1.2
box(sl, rfx, rfy, rfw, rfh, fill=TEAL, radius=0.14,
    text=[("Klasifikasi", {"size": 12.5, "color": "DDF0EC", "bold": True}), ("Random Forest", {"size": 14, "color": WHITE, "bold": True})])
arrow(sl, pwx + pww + 0.04, 6.05, rfx - 0.04, 6.05, color=NAVY, w=1.75)
txt(sl, pwx + pww - 0.05, 5.72, rfx - (pwx + pww) + 0.1, 0.3, "14 Fitur", size=10.5, color=NAVY, bold=True, align="c")

# Keputusan, Alert & Blokir IP box
kpx = 12.35; kpy = 7.15; kpw = 2.2; kph = 1.15
box(sl, kpx, kpy, kpw, kph, fill=WHITE, line=BRICK, lw=2.0, radius=0.14,
    text=[("Keputusan, Alert", {"size": 12.5, "bold": True, "color": BRICK}), ("& Blokir IP", {"size": 12.5, "bold": True, "color": NAVY})])
arrow(sl, rfx + rfw / 2, rfy + rfh + 0.03, kpx + kpw / 2, kpy - 0.04, color=BRICK, w=1.75)
txt(sl, rfx + rfw / 2 + 0.08, 6.72, 1.5, 0.32, "Prediksi Scan", size=10.5, color=BRICK, bold=True)

# Feedback arrow: Keputusan -> Reload Blocklist -> back to ModSecurity/Nginx
arrow(sl, kpx - 0.03, 7.72, 8.95, 7.72, color=BRICK, w=1.75, head=False)
arrow(sl, 8.95, 7.72, 8.95, 4.84, color=BRICK, w=1.75)

# 4. Bottom Audit Log cylinder (dashed write & dashed async read)
cy_log_x = 7.45; cy_log_y = 9.05; cy_log_w = 2.15; cy_log_h = 1.35
cylinder(sl, cy_log_x, cy_log_y, cy_log_w, cy_log_h, fill=BLUE_BG, line=BLUE_LN,
         text=["Nginx JSON &", "ModSec Audit Log"], size=11.5)
# Dashed down from ModSec -> Log
arrow(sl, msx + 0.85, msy + msh + 0.04, msx + 0.85, cy_log_y - 0.04, color=SLATE, w=1.6, dash=True)
txt(sl, msx + 0.0, 6.75, 0.8, 0.3, "Tulis Log", size=10.5, color=SLATE, bold=True, align="r")
# Dashed right & up from Log -> Parser
arrow(sl, cy_log_x + cy_log_w + 0.03, 9.72, pwx + pww / 2, 9.72, color=SLATE, w=1.6, dash=True, head=False)
arrow(sl, pwx + pww / 2, 9.72, pwx + pww / 2, pwy + pwh + 0.04, color=SLATE, w=1.6, dash=True)
box(sl, 9.75, 8.65, 1.65, 0.32, fill=CREAM, radius=0.1, text="Baca Asinkron", size=10.5, color=SLATE, bold=True)
# Reload Blocklist label placed cleanly clear of dashed vertical line
box(sl, 10.65, 7.55, 1.62, 0.34, fill=LAV_BG, radius=0.12, text="Reload Blocklist", size=10, color=BRICK, bold=True)

# 5. Right column: 3 Cylinders
cx_r = 15.8; cw_r = 1.98; ch_r = 1.25
cylinder(sl, cx_r, 3.55, cw_r, ch_r, text=["MySQL", "Rolepath"], size=12)
cylinder(sl, cx_r, 5.42, cw_r, ch_r, text=["Model RF", "(.joblib)"], size=12)
cylinder(sl, cx_r, 7.10, cw_r, ch_r, text=["Blocklist IP", "Nginx"], size=12)

arrow(sl, rpx + rpw + 0.04, 4.17, cx_r - 0.04, 4.17, color=NAVY, w=1.6)
txt(sl, rpx + rpw, 3.82, cx_r - (rpx + rpw), 0.3, "Query Data", size=10, color=SLATE, bold=True, align="c")
arrow(sl, cx_r - 0.04, 6.05, rfx + rfw + 0.04, 6.05, color=NAVY, w=1.6)
txt(sl, rfx + rfw, 5.70, cx_r - (rfx + rfw), 0.3, "Muat Model", size=10, color=SLATE, bold=True, align="c")
arrow(sl, kpx + kpw + 0.04, 7.72, cx_r - 0.04, 7.72, color=BRICK, w=1.6)
txt(sl, kpx + kpw, 7.37, cx_r - (kpx + kpw), 0.3, "Tulis IP", size=10, color=BRICK, bold=True, align="c")

# Simple takeaway strip at bottom-right
box(sl, 11.75, 9.15, 6.05, 1.15, fill=WHITE, line=TEAL, lw=1.5, radius=0.14, align="l", inset=0.22,
    text=[("Inti Desain:", {"size": 12.5, "bold": True, "color": TEAL}),
          ("AI membaca log di belakang layar (asinkron), sehingga tidak memperlambat pengguna normal.", {"size": 12.5, "color": NAVY})])
notes(sl, "CONTEKAN BICARA SLIDE 5:\n"
      "Ini alur kerja sistem Hybrid WAF kami, sesuai diagram arsitektur di laporan:\n"
      "1. Semua trafik (user normal maupun scanner) masuk dulu ke Nginx Reverse Proxy untuk cek apakah IP-nya sudah masuk daftar blokir.\n"
      "2. Selanjutnya masuk ke ModSecurity + OWASP CRS. Kalau ketahuan scanner standar, langsung ditolak. Kalau lolos, diteruskan ke aplikasi Rolepath dan MySQL.\n"
      "3. Secara bersamaan, ModSecurity menulis catatan ke Audit Log. Di belakang layar (asinkron), program Python kami membaca log itu, "
      "mengelompokkan setiap 15 request, lalu meminta model Random Forest menilai apakah itu scanner.\n"
      "4. Jika terdeteksi scanner, IP otomatis ditulis ke Blocklist Nginx lalu di-reload, sehingga request berikutnya langsung ditolak.")

# =====================================================================
# SLIDE 6 — Testbed & Dataset (Ultra-Clean & Spacious!)
sl = S[5]
header(sl, "M1 & M2  |  LINGKUNGAN UJI & DATA LATIH", "Testbed Staging & Ringkasan Dataset",
       "Seluruh data dikumpulkan secara aman di server staging terisolasi (bukan server produksi).")
# Left: Clean 5-layer stack (larger text, no cluttered footnotes)
card(sl, L, 2.85, 6.2, 7.7)
label(sl, L + 0.3, 3.05, 5.6, "SERVER STAGING TERISOLASI · M1", size=13.5)
layers = [("Generator Trafik", SOFT, NAVY),
          ("Nginx Reverse Proxy", SLATE, WHITE),
          ("ModSecurity v3.0.17", NAVY, WHITE),
          ("OWASP CRS v4.30.0", NAVY, WHITE),
          ("Rolepath · Laravel 13", TEAL, WHITE)]
lx = L + 0.45; lw_ = 5.3
for i, (t, f, c1) in enumerate(layers):
    y = 3.65 + i * 1.35
    box(sl, lx, y, lw_, 0.98, fill=f, radius=0.14, align="c",
        text=t, size=17.5, color=c1, bold=True)
    if i < 4:
        arrow(sl, lx + lw_ / 2, y + 1.02, lx + lw_ / 2, y + 1.32, color=NAVY, w=2.0)

# Right: 3 Big KPI cards + 2 Clean Summary Cards (Zero tiny numbers!)
kx = 7.65; kw = (R - kx - 0.5) / 3
for i, (v, t) in enumerate([("155", "Skenario Uji"), ("75.387", "Request HTTP"), ("14.647", "Jendela (W=15)")]):
    box(sl, kx + i * (kw + 0.25), 2.85, kw, 1.5, fill=NAVY, radius=0.14,
        text=[(v, {"size": 36, "bold": True, "color": CREAM}), (t, {"size": 14, "color": SAND})])

# Big Normal Card
card(sl, kx, 4.65, R - kx, 2.65, line=TEAL, lw=1.5)
box(sl, kx + 0.3, 4.92, 2.5, 0.44, fill=TEAL, radius=0.22, text="TRAFIK NORMAL", size=13, color=WHITE, bold=True)
txt(sl, kx + 3.05, 4.88, 6.8, 0.5, "35 Skenario  ·  2.031 Request", size=22, bold=True, color=TEAL, anchor="m")
box(sl, kx + 0.3, 5.65, 4.6, 1.35, fill=SOFT2, radius=0.12, align="l", inset=0.24,
    text=[("Pengguna Manusia (20 run)", {"size": 15, "bold": True, "color": NAVY}),
          ("Guest & Student · 1.106 request", {"size": 13.5, "color": SLATE})])
box(sl, kx + 5.2, 5.65, R - kx - 5.5, 1.35, fill=TEAL_BG, radius=0.12, align="l", inset=0.24,
    text=[("Bot Sah / Hard Negative (15 run)", {"size": 15, "bold": True, "color": TEAL}),
          ("Crawler, Link Checker, Uptime · 925 req", {"size": 13.5, "color": NAVY})])

# Big Scanning Card
card(sl, kx, 7.6, R - kx, 2.95, line=BRICK, lw=1.5)
box(sl, kx + 0.3, 7.87, 2.5, 0.44, fill=BRICK, radius=0.22, text="TRAFIK SCANNING", size=13, color=WHITE, bold=True)
txt(sl, kx + 3.05, 7.83, 6.8, 0.5, "120 Skenario  ·  73.356 Request", size=22, bold=True, color=BRICK, anchor="m")
tools6 = [("Nikto 2.6.1", "56.993 req", "40 run · CLI asli", BRICK),
          ("OWASP ZAP", "9.031 req", "40 run · simulasi", AMBER),
          ("sqlmap 1.6.4", "7.332 req", "40 run · CLI asli", NAVY)]
tw6 = (R - kx - 0.6 - 0.5) / 3
for i, (tn, tv, ts, tc) in enumerate(tools6):
    tx6 = kx + 0.3 + i * (tw6 + 0.25)
    box(sl, tx6, 8.6, tw6, 1.25, fill=SOFT2, line=tc, lw=1.25, radius=0.12,
        text=[(tn, {"size": 14.5, "bold": True, "color": tc}),
              (tv, {"size": 19, "bold": True, "color": NAVY}),
              (ts, {"size": 11.5, "color": SLATE})])
txt(sl, kx + 0.3, 10.0, R - kx - 0.6, 0.4, "Masing-masing diuji dalam 4 mode: Default · Ganti Browser · Lambat · Gabungan",
    size=13, color=SLATE, bold=True)
notes(sl, "CONTEKAN BICARA SLIDE 6:\n"
      "Di kiri adalah lingkungan uji kami di VPS staging terisolasi, jadi aman tidak mengganggu Rolepath asli. "
      "Trafik masuk lewat Nginx, ModSecurity, dan CRS lalu ke Rolepath, dan semua lognya terekam otomatis.\n"
      "Di kanan adalah ringkasan data yang berhasil kami kumpulkan: total 155 skenario uji (run) dengan 75.387 request HTTP. "
      "Datanya terbagi dua:\n"
      "- Trafik Normal (35 skenario, 2.031 request): pengguna biasa (guest & student) ditambah bot sah (crawler, link checker, uptime monitor) "
      "supaya AI tidak sembarangan memblokir bot yang sah.\n"
      "- Trafik Scanning (120 skenario, 73.356 request): dari 3 alat (Nikto, ZAP, sqlmap), masing-masing diuji dalam 4 mode: "
      "default, ganti nama browser, diperlambat, dan gabungan keduanya.")

# =====================================================================
# SLIDE 7 — Cara AI Mengenali Scanner (Super Clear & Non-Jargon!)
sl = S[6]
header(sl, "M3  |  CARA KERJA AI RANDOM FOREST (RUMUSAN MASALAH 2)", "Bagaimana AI Mengenali Aktivitas Scanning?",
       "AI tidak hanya melihat 1 request, tapi membaca pola perilaku dari 15 request terakhir per alamat IP.")

# Top: 3 human-readable feature cards
groups = [("4", "Ciri Isi Request", "Apa yang dikirim ke server?", NAVY,
           ["Rata-rata jumlah parameter URL", "Panjang payload terbesar & rata-rata", "Persentase akses path sensitif", "(cth: /admin, /.env, /login)"]),
          ("6", "Ciri Pola Perilaku", "Bagaimana ritme & responsnya?", TEAL,
           ["Jumlah halaman unik yang diakses", "Persentase error 404 & total error", "Kecepatan request per detik", "Rata-rata & variasi jeda waktu"]),
          ("4", "Ciri Sinyal WAF (CRS)", "Apa catatan dari ModSecurity?", SLATE,
           ["Skor anomali tertinggi di CRS", "Rata-rata jumlah aturan CRS kena", "Deteksi Rule 913 (scanner)", "Persentase User-Agent scanner"])]
gw = (CW - 0.6) / 3
for i, (n, t, d, c, items) in enumerate(groups):
    x = L + i * (gw + 0.3)
    header_card(sl, x, 2.85, gw, 3.65, c, hh=1.0)
    txt(sl, x + 0.28, 2.85, 0.75, 1.0, n, size=40, color=WHITE, bold=True, anchor="m")
    txt(sl, x + 1.08, 3.03, gw - 1.25, 0.38, t, size=18, color=WHITE, bold=True)
    txt(sl, x + 1.08, 3.44, gw - 1.25, 0.3, d, size=12, color=SAND)
    for j, it in enumerate(items):
        fy = 4.08 + j * 0.52
        is_note = it.startswith("(")
        if not is_note:
            circle(sl, x + 0.25, fy + 0.14, 0.1, c)
        txt(sl, x + 0.48, fy, gw - 0.68, 0.4, it, size=13.5 if not is_note else 12, color=SLATE if is_note else NAVY,
            anchor="m")

# Bottom-left: Simple 3-step Sliding Window explanation
card(sl, L, 6.8, 8.35, 3.75, line=NAVY, lw=1.25)
label(sl, L + 0.3, 6.95, 7.8, "CONTOH CARA KERJA JENDELA 15 REQUEST (SLIDING WINDOW)", size=13, color=NAVY)
steps7 = [("1", "Kumpulkan 15 Req", "Setiap 15 request dari 1 IP digabung jadi 1 jendela", NAVY),
          ("2", "Hitung 14 Ciri", "Pola error 404, jeda waktu, & skor CRS diringkas", TEAL),
          ("3", "Keputusan AI", "Jika skor AI ≥ 0,65 → IP diblokir di request ke-16!", BRICK)]
sw7 = 2.35; sg7 = 0.38
for i, (num, st, sd, c) in enumerate(steps7):
    sx7 = L + 0.3 + i * (sw7 + sg7)
    box(sl, sx7, 7.5, sw7, 2.1, fill=SOFT2, line=c, lw=1.5, radius=0.14)
    circle(sl, sx7 + sw7 / 2 - 0.25, 7.65, 0.5, c, num, size=16)
    txt(sl, sx7 + 0.12, 8.22, sw7 - 0.24, 0.36, st, size=14, color=c, bold=True, align="c")
    txt(sl, sx7 + 0.12, 8.62, sw7 - 0.24, 0.9, sd, size=11.5, color=NAVY, align="c")
    if i < 2:
        arrow(sl, sx7 + sw7 + 0.05, 8.55, sx7 + sw7 + sg7 - 0.05, 8.55, color=NAVY, w=1.75)
txt(sl, L + 0.3, 9.8, 7.8, 0.55, "Jendela digeser tiap 5 request (step = 5) sehingga pola serangan terus dipantau.",
    size=12.5, color=SLATE, bold=True)

# Bottom-right: Simple Validation Explanation
gx = L + 8.65; gwc = R - gx
card(sl, gx, 6.8, gwc, 3.75, line=TEAL, lw=1.25)
label(sl, gx + 0.3, 6.95, gwc - 0.5, "CARA MELATIH & MENGUJI AI AGAR JUJUR", size=13, color=TEAL)
vitems = [("Model: Random Forest", "200 pohon keputusan (max_depth 12) untuk membedakan normal vs scan.", NAVY),
          ("Anti Bocor (5-Fold GroupKFold)", "1 sesi uji utuh tidak pernah dipecah antara data latih & data uji.", TEAL),
          ("Penilaian Adil (Run-Balanced)", "Tiap skenario uji diberi bobot sama agar Nikto tidak mendominasi.", SLATE)]
for i, (vt, vd, vc) in enumerate(vitems):
    vy = 7.45 + i * 0.98
    box(sl, gx + 0.28, vy, gwc - 0.56, 0.84, fill=SOFT2, line=LINE, radius=0.12)
    box(sl, gx + 0.28, vy, 0.12, 0.84, fill=vc, shape=MSO_SHAPE.RECTANGLE)
    txt(sl, gx + 0.55, vy + 0.06, gwc - 0.95, 0.32, vt, size=14, color=vc, bold=True)
    txt(sl, gx + 0.55, vy + 0.4, gwc - 0.95, 0.4, vd, size=12, color=NAVY)
notes(sl, "CONTEKAN BICARA SLIDE 7:\n"
      "Slide ini menjelaskan bagaimana AI Random Forest kami bekerja mengenali scanner.\n"
      "Pertama, dari log HTTP, kami mengekstrak 14 ciri yang terbagi 3 kelompok: 4 ciri isi request (parameter, panjang payload, path sensitif), "
      "6 ciri pola perilaku (berapa banyak halaman error 404, seberapa cepat requestnya), dan 4 ciri sinyal dari ModSecurity.\n"
      "Kedua, cara bacanya pakai jendela 15 request per IP. Jadi setelah terkumpul 15 request, AI menghitung 14 ciri tadi lalu memutuskan "
      "apakah IP ini normal atau scanner. Kalau scanner, request ke-16 langsung diblokir.\n"
      "Ketiga, untuk memastikan nilai akurasi kami jujur dan tidak bocor, kami pakai 5-Fold GroupKFold: data dari 1 sesi uji yang sama "
      "tidak pernah tercampur di data latih dan data uji sekaligus, serta tiap sesi uji diberi bobot adil.")

# =====================================================================
# SLIDE 8 — Hasil Klasifikasi (Ultra-Clean & Bold!)
sl = S[7]
header(sl, "M3  |  HASIL AKURASI ROLEPATH STAGING (RUMUSAN MASALAH 3)", "Seberapa Akurat Hybrid WAF Dibanding WAF Standar?",
       "Hybrid WAF menangkap 100% serangan scanning di staging tanpa salah blokir pengguna normal.")
card(sl, L, 2.85, 9.4, 7.7)
label(sl, L + 0.35, 3.05, 8.7, "PERSENTASE SERANGAN TERTANGKAP (155 SKENARIO UJI)", size=13.5)
pic(sl, os.path.join(CH, "s08_clean.png"), L + 0.3, 3.85, 8.8, 5.8)

rx = 10.85; rw = R - rx
box(sl, rx, 2.85, rw, 3.65, fill=TEAL, radius=0.16)
txt(sl, rx + 0.35, 3.12, rw - 0.7, 0.35, "BATAS KEPUTUSAN OPTIMAL", size=13, color="DDF0EC", bold=True)
txt(sl, rx + 0.35, 3.55, rw - 0.7, 1.0, "T = 0,65", size=54, color=WHITE, bold=True)
txt(sl, rx + 0.35, 4.75, rw - 0.7, 1.4,
    ["•  120 / 120 scanner tertangkap (100%)",
     "•  0 / 35 pengguna normal salah blokir"],
    size=16, color=WHITE, bold=True, sa=10)

box(sl, rx, 6.8, rw, 3.75, fill=NAVY, radius=0.16)
txt(sl, rx + 0.35, 7.08, rw - 0.7, 0.35, "KENAPA DINAIKKAN DARI 0,50 KE 0,65?", size=13, color=AMBER_L, bold=True)
txt(sl, rx + 0.35, 7.52, rw - 0.7, 0.7, "3 Salah Blokir → 0", size=30, color=WHITE, bold=True)
txt(sl, rx + 0.35, 8.38, rw - 0.7, 1.85,
    "Di batas awal 0,50, ada 1 bot sah (link checker) sempat dicurigai karena memicu banyak 404. Setelah dinaikkan ke 0,65, hasilnya bersih tanpa salah blokir.",
    size=15, color=SAND, ls=1.25)
notes(sl, "CONTEKAN BICARA SLIDE 8:\n"
      "Slide ini menjawab rumusan masalah ketiga: seberapa jauh peningkatan akurasi Hybrid WAF dibanding WAF standar.\n"
      "Di grafik kiri terlihat jelas: WAF standar Rule 913 hanya menangkap 16,67% serangan. WAF CRS penuh menangkap 83,87%, masih ada 2.707 yang lolos. "
      "Sedangkan Hybrid WAF kami menangkap 100% serangan.\n"
      "Di kanan adalah hasil audit kami. Awalnya di batas skor AI 0,50, ada 1 bot sah (link checker) yang sempat salah diblokir sebanyak 3 jendela "
      "karena dia mengecek banyak link rusak (404) dengan cepat, dengan skor AI 0,64. "
      "Maka kami menaikkan batas keputusan (threshold) ke 0,65. Hasilnya sempurna: 0 dari 35 sesi normal salah blokir, dan 120 dari 120 sesi scanner tetap tertangkap.")

# =====================================================================
# SLIDE 9 — 4 Bukti Model AI Benar-Benar Pintar (Minimalist 2x2 Grid!)
sl = S[8]
header(sl, "M3  |  UJI KETANGGUHAN MODEL AI", "4 Bukti AI Benar-Benar Membaca Perilaku",
       "Pengujian tambahan untuk memastikan AI tidak sekadar menghafal nama scanner.")

cw2 = (CW - 0.45) / 2
# Card 1 (Top-Left): Uji Ablasi
card(sl, L, 2.85, cw2, 3.65, line=TEAL, lw=1.5)
box(sl, L + 0.3, 3.08, 1.35, 0.38, fill=TEAL, radius=0.19, text="BUKTI 1", size=12, color=WHITE, bold=True)
txt(sl, L + 1.85, 3.08, cw2 - 2.1, 0.38, "Tidak Hafal Nama Scanner (Ablasi)", size=17, bold=True, anchor="m")
box(sl, L + 0.35, 3.78, 3.2, 1.45, fill=SOFT2, line=NAVY, lw=1.25, radius=0.12,
    text=[("Dengan Sinyal WAF", {"size": 12.5, "color": SLATE, "bold": True}),
          ("99,61%", {"size": 34, "color": NAVY, "bold": True})])
txt(sl, L + 3.62, 4.1, 0.85, 0.8, "=", size=36, color=TEAL, bold=True, align="c", anchor="m")
box(sl, L + 4.55, 3.78, 3.2, 1.45, fill=TEAL_BG, line=TEAL, lw=1.5, radius=0.12,
    text=[("Perilaku Saja", {"size": 12.5, "color": TEAL, "bold": True}),
          ("99,61%", {"size": 34, "color": TEAL, "bold": True})])
txt(sl, L + 0.35, 5.5, cw2 - 0.7, 0.75, "Akurasi tetap sama meski User-Agent & sinyal WAF dibuang.", size=14, color=NAVY)

# Card 2 (Top-Right): Top 3 Faktor Paling Berpengaruh (Clean bars, no tiny text!)
rx9 = L + cw2 + 0.45
card(sl, rx9, 2.85, cw2, 3.65, line=NAVY, lw=1.25)
box(sl, rx9 + 0.3, 3.08, 1.35, 0.38, fill=NAVY, radius=0.19, text="BUKTI 2", size=12, color=WHITE, bold=True)
txt(sl, rx9 + 1.85, 3.08, cw2 - 2.1, 0.38, "3 Faktor Paling Dilihat AI", size=17, bold=True, anchor="m")
top3 = [("Skor Anomali WAF", 18.9, SLATE), ("Jumlah Aturan WAF", 17.2, NAVY), ("Rasio Total Error", 13.7, TEAL)]
for i, (fn, fv, fc) in enumerate(top3):
    fy = 3.82 + i * 0.82
    txt(sl, rx9 + 0.35, fy, 2.6, 0.52, fn, size=14, bold=True, anchor="m")
    box(sl, rx9 + 3.05, fy + 0.08, 3.6, 0.36, fill=SOFT2, radius=0.18)
    box(sl, rx9 + 3.05, fy + 0.08, 3.6 * (fv / 22.0), 0.36, fill=fc, radius=0.18)
    txt(sl, rx9 + 6.8, fy, 1.0, 0.52, f"{fv:.1f}%".replace(".", ","), size=15, color=fc, bold=True, anchor="m")

# Card 3 (Bottom-Left): Uji Scanner Baru (3 Big Clean KPI Pills!)
card(sl, L, 6.8, cw2, 3.75, line=AMBER, lw=1.25)
box(sl, L + 0.3, 7.05, 1.35, 0.38, fill=AMBER, radius=0.19, text="BUKTI 3", size=12, color=WHITE, bold=True)
txt(sl, L + 1.85, 7.05, cw2 - 2.1, 0.38, "Uji Scanner Baru (Belum Dilatih)", size=17, bold=True, anchor="m")
lotos = [("sqlmap", "100%", TEAL), ("OWASP ZAP", "98,4%", TEAL), ("Nikto (lambat)", "72,1%", AMBER)]
lw3 = 2.3; lg3 = 0.28
for i, (ln, lv, lc) in enumerate(lotos):
    lx9 = L + 0.32 + i * (lw3 + lg3)
    box(sl, lx9, 7.75, lw3, 1.65, fill=lc, radius=0.14,
        text=[(ln, {"size": 14, "bold": True, "color": "F2F5F4"}),
              (lv, {"size": 32, "bold": True, "color": WHITE})])
txt(sl, L + 0.35, 9.65, cw2 - 0.7, 0.65, "Nikto mode lambat dicatat jujur sebagai batas generalisasi.", size=13.5, color=SLATE)

# Card 4 (Bottom-Right): Kenapa W = 15? (Ultra-clean!)
card(sl, rx9, 6.8, cw2, 3.75, line=TEAL, lw=1.25)
box(sl, rx9 + 0.3, 7.05, 1.35, 0.38, fill=SLATE, radius=0.19, text="BUKTI 4", size=12, color=WHITE, bold=True)
txt(sl, rx9 + 1.85, 7.05, cw2 - 2.1, 0.38, "Kenapa Jendela 15 Request?", size=17, bold=True, anchor="m")
wcards = [("W = 5", "Terlalu singkat", SOFT2, LINE, NAVY, SLATE),
          ("W = 15 ★", "Paling seimbang", TEAL, TEAL, WHITE, "DDF0EC"),
          ("W = 30", "2× lebih lambat", SOFT2, LINE, NAVY, SLATE)]
for i, (wt, ws, wf, wl, wc1, wc2) in enumerate(wcards):
    wx = rx9 + 0.32 + i * (lw3 + lg3)
    box(sl, wx, 7.75, lw3, 1.65, fill=wf, line=wl, lw=1.5, radius=0.14,
        text=[(wt, {"size": 24, "bold": True, "color": wc1}),
              (ws, {"size": 13.5, "bold": True, "color": wc2})])
txt(sl, rx9 + 0.35, 9.65, cw2 - 0.7, 0.65, "Cukup cepat memblokir scanner, namun tetap stabil (0% salah blokir).", size=13.5, color=NAVY)
notes(sl, "CONTEKAN BICARA SLIDE 9:\n"
      "Untuk membuktikan AI kami benar-benar pintar dan bukan sekadar menghafal, kami lakukan 4 pengujian tambahan:\n"
      "1. Uji Ablasi: meskipun semua sinyal WAF dan User-Agent kami buang (tersisa 10 fitur perilaku saja), akurasinya tetap sama (99,61%). "
      "Artinya AI benar-benar belajar membaca perilaku.\n"
      "2. Faktor Terpenting: AI paling banyak melihat kombinasi skor anomali WAF, rasio error 404, jumlah parameter, dan panjang payload.\n"
      "3. Uji Scanner Baru (LOTO): kalau 1 jenis scanner disembunyikan saat latihan, sqlmap baru tetap tertangkap 100% dan ZAP 98,38%. "
      "Nikto baru turun ke 72,14% di mode lambat—ini kami catat jujur sebagai batas generalisasi.\n"
      "4. Ukuran Jendela: W = 15 dipilih karena paling seimbang. Kalau W = 30 memang 100%, tapi scanner sudah terlanjur mengirim 2× lebih banyak request sebelum diblokir.")

# =====================================================================
# SLIDE 10 — Validasi Dataset Sekunder (Super Ringkas & Langsung Intinya!)
sl = S[9]
header(sl, "M3 v3  |  REVISI BIMBINGAN — DATASET SEKUNDER DARI INTERNET", "Hasil Uji di Data Server Luar (AIT & CSIC 2010)",
       "Agar tidak hanya mengandalkan data Rolepath sendiri (100%), model kami uji pada 2 dataset publik dari internet.")

# Left: Clean 3-bar chart + 1-line takeaway
card(sl, L, 2.85, 9.7, 7.7, line=NAVY, lw=1.25)
label(sl, L + 0.3, 3.0, 9.1, "RINGKASAN HASIL UJI DATASET SEKUNDER (F1-SCORE)", size=13)
pic(sl, os.path.join(CH, "s10_simple_ext.png"), L + 0.25, 3.6, 9.2, 4.4)
box(sl, L + 0.3, 8.35, 9.1, 1.9, fill=TEAL_BG, line=TEAL, lw=1.25, radius=0.12, align="l", inset=0.25,
    text=[("Kesimpulan Utama:", {"size": 14, "bold": True, "color": TEAL}),
          ("Saat langsung diuji ke server luar, hasilnya realistis di 85,89% (tidak 100%).", {"size": 13.5, "bold": True, "color": NAVY}),
          ("Setelah dilatih gabungan dengan data luar, salah blokir turun drastis jadi 0,09%!", {"size": 13, "color": NAVY})],
    ls=1.2)

# Right Top: Plain-Indonesian explanation of AIT
rx10 = L + 10.0; rw10 = R - rx10
box(sl, rx10, 2.85, rw10, 4.25, fill=NAVY, radius=0.16)
txt(sl, rx10 + 0.32, 3.08, rw10 - 0.64, 0.35, "1 · DATA SERVER LUAR (AIT LOG DATA SET V2)", size=12.5, color=AMBER_L, bold=True)
txt(sl, rx10 + 0.32, 3.55, rw10 - 0.64, 0.5, "72.897 request · 2 scanner baru", size=19, color=WHITE, bold=True)
txt(sl, rx10 + 0.32, 4.2, rw10 - 0.64, 2.6,
    ["•  Berasal dari server perusahaan lain (bukan Rolepath) dengan scanner baru: dirb & wpscan.",
     "•  Scanner baru langsung tertangkap nyaris sempurna (dirb 100% & wpscan 99,84%).",
     "•  Sempat ada salah blokir karena beda jenis aplikasi (OwnCloud/Webmail) → selesai setelah dilatih gabungan (F1 99,96%)."],
    size=13, color=SAND, sa=8, ls=1.15)

# Right Bottom: Plain-Indonesian explanation of CSIC 2010
card(sl, rx10, 7.35, rw10, 3.2, line=SLATE, lw=1.25)
txt(sl, rx10 + 0.32, 7.55, rw10 - 0.64, 0.35, "2 · DATA ANOMALI HTTP (CSIC 2010)", size=12.5, color=SLATE, bold=True)
txt(sl, rx10 + 0.32, 7.98, rw10 - 0.64, 0.45, "61.065 request · F1 = 85,62%", size=18, color=NAVY, bold=True)
txt(sl, rx10 + 0.32, 8.58, rw10 - 0.64, 1.75,
    ["•  Dataset publik tanpa info waktu & error 404 (hanya isi request).",
     "•  Membuktikan: cek isi request saja hanya ~85% — butuh pola jendela 15 request agar akurat."],
    size=13, color=SLATE, sa=7, ls=1.15)
notes(sl, "CONTEKAN BICARA SLIDE 10 (SINGKAT & INTINYA SAJA):\n"
      "Pak, sesuai masukan Bapak kemarin supaya tidak hanya menguji di data Rolepath sendiri, kami sudah menambahkan 2 dataset sekunder dari internet.\n"
      "Pertama, AIT Log Data Set V2 dari server perusahaan lain yang punya 2 scanner baru (dirb & wpscan). "
      "Saat model Rolepath langsung diuji ke sana tanpa dilatih ulang, hasilnya realistis di 85,89%—tidak 100%, karena ada salah blokir pada aplikasi berbeda seperti OwnCloud. "
      "Tapi scanner barunya tetap tertangkap hampir 100%. Setelah dilatih gabungan, salah blokir langsung turun jadi 0,09% (F1 99,96%).\n"
      "Kedua, kami uji juga di CSIC 2010 (61 ribu request anomali). Karena tanpa data waktu dan error 404, hasilnya 85,62%—ini sekaligus membuktikan bahwa pola jendela 15 request memang sangat membantu.")

# =====================================================================
# SLIDE 11 — Prototipe Real-Time & SOC Dashboard (UPDATED WITH NEW SOC SCREENSHOT!)
sl = S[10]
header(sl, "M4  |  PROTOTIPE REAL-TIME & REVISI SOC DASHBOARD", "Prototipe Real-Time & SOC War-Room",
       "Dashboard SIEM telah ditingkatkan menjadi Security Operations Center (SOC) dengan Incident Triage & MITRE ATT&CK.")
pipe = [("modsec_audit.log", SOFT, NAVY), ("window W = 15 / IP", SOFT, NAVY), ("RF · T = 0,65", TEAL, WHITE),
        ("alerts.jsonl", SOFT, NAVY), ("blocklist_ips.conf", SOFT, NAVY), ("reload Nginx → 403", BRICK, WHITE)]
pw = 2.42; pg = (CW - 6 * pw) / 5
for i, (t, f, c) in enumerate(pipe):
    x = L + i * (pw + pg)
    box(sl, x, 2.85, pw, 0.6, fill=f, radius=0.3, text=t, size=12.5, color=c, bold=True,
        font=MONO if "." in t and "T =" not in t and "Nginx" not in t else FONT)
    if i < 5:
        arrow(sl, x + pw + 0.06, 3.15, x + pw + pg - 0.06, 3.15, color=NAVY, w=1.75)
card(sl, L, 3.75, 7.4, 6.8)
label(sl, L + 0.3, 3.92, 4.5, "UJI END-TO-END · 3 SKENARIO", size=13)
box(sl, L + 5.35, 3.88, 1.8, 0.38, fill=TEAL, radius=0.19, text="3/3 LULUS", size=12, color=WHITE, bold=True)
scen = [("1 · User Normal", "tetap dilayani", ("Pengguna", NAVY, None, WHITE),
         ("L1", "lolos", WHITE, TEAL, TEAL), ("L2", "normal", WHITE, TEAL, TEAL), ("HTTP 200", TEAL)),
        ("2 · sqlmap Default", "diblok CRS seketika", ("sqlmap", BRICK, None, WHITE),
         ("L1", "BLOKIR", BRICK, None, WHITE), ("L2", "—", SOFT2, "B8AF9E", "8A8270"), ("403 · Req #1", BRICK)),
        ("3 · Evasive ua_slow", "lolos CRS, ditangkap RF", ("ua_slow", AMBER, None, WHITE),
         ("L1", "lolos", WHITE, AMBER, AMBER), ("L2", "RF deteksi", TEAL, None, WHITE), ("403 · Req #16", BRICK))]
for i, (cap, sub, actor, n1, n2, out) in enumerate(scen):
    y = 4.45 + i * 2.0
    txt(sl, L + 0.3, y, 3.4, 0.32, cap, size=14, bold=True)
    txt(sl, L + 3.4, y + 0.02, 3.75, 0.32, sub, size=12, color=SLATE, align="r")
    fy = y + 0.45; fh = 1.0
    a_t, a_f, a_l, a_c = actor
    box(sl, L + 0.3, fy, 1.55, fh, fill=a_f, radius=0.14, text=a_t, size=13, color=a_c, bold=True)
    xs = [L + 2.2, L + 3.85]
    for j, (k, st, f, ln, c) in enumerate([n1, n2]):
        box(sl, xs[j], fy, 1.32, fh, fill=f, line=ln, lw=1.75, radius=0.14,
            text=[(k, {"size": 10.5, "bold": True, "color": c}), (st, {"size": 13, "bold": True, "color": c})])
    box(sl, L + 5.5, fy, 1.65, fh, fill=out[1], radius=0.14, text=out[0], size=13, color=WHITE, bold=True)
    for (a, b) in [(L + 1.85, L + 2.2), (L + 3.52, L + 3.85), (L + 5.17, L + 5.5)]:
        arrow(sl, a + 0.04, fy + fh / 2, b - 0.04, fy + fh / 2, color="8A8FB0", w=1.5)

# Right: NEW SOC Dashboard Screenshot Frame
fx = 8.8; fw = R - fx
imw = fw - 0.3; imh = imw / (1024 / 578)
box(sl, fx, 3.75, fw, 0.42 + imh + 0.15, fill=NAVY, radius=0.14)
for k, c in enumerate([BRICK, AMBER, TEAL]):
    circle(sl, fx + 0.2 + k * 0.22, 3.89, 0.14, c)
txt(sl, fx + 0.95, 3.8, fw - 1.1, 0.32, [[("Rolepath SOC War-Room  ·  ", {}), ("dashboard_app.py :5000", {"font": MONO})]],
    size=11.5, color=SAND, anchor="m")
pic(sl, SOC_IMG, fx + 0.15, 4.17, imw, imh)
box(sl, fx, 9.48, fw, 1.07, fill=TEAL_BG, line=TEAL, lw=1.25, radius=0.14, align="l", inset=0.22,
    text=[[("Upgrade SOC (Revisi): ", {"bold": True, "color": TEAL}),
           ("Threat Level dinamis, Live Incident Queue + MITRE ATT&CK (T1595), tombol Contain / Resolve / FP, MTTD, Playbook SOAR, & Export CSV.", {})]],
    size=12.5)
notes(sl, "CONTEKAN BICARA SLIDE 11 (SOC DASHBOARD BARU):\n"
      "Sesuai arahan Bapak kemarin, tampilan dashboard SIEM di port 5000 sudah kami ubah menjadi lebih berorientasi SOC (Security Operations Center).\n"
      "Di bagian atas langsung tampil SOC Threat Level (Normal/Elevated/Critical), jumlah insiden aktif, Mean Time to Detect (MTTD 4,64 detik), dan tingkat Auto-Containment.\n"
      "Di tengah ada Live SOC Incident Queue lengkap dengan ID insiden, pemetaan MITRE ATT&CK T1595 Vulnerability Scanning, serta tombol aksi cepat analis SOC: "
      "Contain IP, Resolve, dan tandai False Positive, plus fitur Export CSV dan audit trail aktivitas analis.")

# =====================================================================
# SLIDE 12 — Uji Langsung 10 Skenario (Clean 4-Column Table & Crisp Badge)
sl = S[11]
header(sl, "M5 · BAGIAN A  |  PENGUJIAN LANGSUNG DI STAGING (RUMUSAN MASALAH 4)", "Uji 10 Skenario Baru & Kecepatan Deteksi",
       "10 skenario baru di luar data latih diuji langsung di server staging — seluruhnya lulus.")

box(sl, L, 2.85, 5.4, 3.8, fill=TEAL, radius=0.16)
txt(sl, L, 3.05, 5.4, 1.1, "10 / 10", size=64, color=WHITE, bold=True, align="c")
txt(sl, L, 4.18, 5.4, 0.45, "Skenario LULUS", size=22, color=WHITE, bold=True, align="c")
box(sl, L + 0.35, 4.88, 4.7, 0.65, fill="165B51", radius=0.12, text="✓  4 Normal → Aman (0 blokir)", size=14.5, color=TEAL_L, bold=True)
box(sl, L + 0.35, 5.68, 4.7, 0.65, fill="165B51", radius=0.12, text="✓  6 Serangan → Semua diblokir", size=14.5, color=AMBER_L, bold=True)

tx = L + 5.7; tw = R - tx
card(sl, tx, 2.85, tw, 3.8)
label(sl, tx + 0.32, 3.02, tw - 0.6, "KECEPATAN DETEKSI SERANGAN (TIME-TO-DETECT)", size=13.5)
pic(sl, os.path.join(CH, "s11_simple_ttd.png"), tx + 0.38, 3.55, 10.2, 2.85)

rows = [("Skenario Uji (Total = 10)", "Jumlah", "Hasil di Staging", "Status"),
        ("Pengguna Biasa (Guest)", "2×", "Aman — tidak diblokir", "✓ LULUS"),
        ("Bot Sah Link Checker", "2×", "Aman — tidak diblokir", "✓ LULUS"),
        ("sqlmap Default", "2×", "Diblokir Layer 1 · Req #1 (0,0044 dtk)", "✓ LULUS"),
        ("Scanner Tersamar (UA + Lambat)", "3×", "Diblokir Layer 2 · Req #15 (5,4 dtk)", "✓ LULUS"),
        ("Nikto Asli Mode Lambat", "1×", "Diblokir Layer 2 · Req #15 (15,5 dtk)", "✓ LULUS")]
widths = [5.1, 1.9, 7.68, 2.0]
tbl_shape = sl.shapes.add_table(len(rows), len(widths), Inches(L), Inches(6.95), Inches(CW), Inches(3.55))
tbl = tbl_shape.table
for j, w in enumerate(widths):
    tbl.columns[j].width = Inches(w)
for i in range(len(rows)):
    tbl.rows[i].height = Inches(0.59)
for i, row in enumerate(rows):
    for j, val in enumerate(row):
        cell = tbl.cell(i, j)
        cell.fill.solid()
        cell.fill.fore_color.rgb = rgb(NAVY if i == 0 else (WHITE if i % 2 else SOFT2))
        cell.margin_left = cell.margin_right = Inches(0.16)
        cell.margin_top = cell.margin_bottom = Inches(0.03)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame; tf.word_wrap = True
        para = tf.paragraphs[0]
        para.alignment = PP_ALIGN.CENTER if j in (1, 3) else PP_ALIGN.LEFT
        run = para.add_run(); run.text = val
        f = run.font; f.name = FONT
        f.size = Pt(14 if i == 0 else 14)
        f.bold = i == 0 or j in (0, 3)
        if i == 0:
            f.color.rgb = rgb(CREAM)
        elif j == 3:
            f.color.rgb = rgb(TEAL)
        elif j == 2 and "Layer 2" in val:
            f.color.rgb = rgb(TEAL)
        else:
            f.color.rgb = rgb(NAVY)
tblPr = tbl._tbl.tblPr
tblPr.set("bandRow", "0"); tblPr.set("firstRow", "1")
notes(sl, "CONTEKAN BICARA SLIDE 11:\n"
      "Untuk menjawab rumusan masalah keempat tentang kecepatan deteksi, kami menjalankan 10 skenario uji baru langsung di server staging.\n"
      "Kenapa 10 dari 10 dinyatakan LULUS? Rinciannya ada di kotak hijau:\n"
      "- 4 skenario normal (2 pengguna guest dan 2 bot link checker) syarat lulusnya TIDAK boleh diblokir—hasilnya semua aman, skor AI 0.\n"
      "- 6 skenario serangan syarat lulusnya HARUS berhasil diblokir—hasilnya semua terblokir! sqlmap standar diblokir seketika di request pertama "
      "(0,0044 detik) oleh Layer 1. Scanner tersamar (3 kali uji) diblokir AI tepat di request ke-15 dalam 5,34–5,44 detik (skor 0,98). "
      "Begitu juga Nikto asli mode lambat diblokir di request ke-15 dalam 15,50 detik (skor 0,9916).")

# =====================================================================
# SLIDE 13 — Benchmark Performa (Single Clean Chart + 2 Bold Hero Cards!)
sl = S[12]
header(sl, "M5 · BAGIAN B  |  DAMPAK KE KECEPATAN WEB (RUMUSAN MASALAH 5)", "Apakah Hybrid WAF Membuat Rolepath Lemot?",
       "Diukur dengan 100 request pada beban 1, 5, dan 10 pengguna bersamaan — tambahan beban AI sangat kecil.")

card(sl, L, 2.85, 10.4, 7.7)
label(sl, L + 0.35, 3.05, 9.7, "WAKTU TUNGGU HALAMAN: TANPA WAF  vs  CRS SAJA  vs  HYBRID WAF", size=13.5)
pic(sl, os.path.join(CH, "s13_clean_latency.png"), L + 0.3, 3.8, 9.8, 5.9)

cx = L + 10.75; cwd = R - cx
box(sl, cx, 2.85, cwd, 4.1, fill=NAVY, radius=0.16)
box(sl, cx + 0.35, 3.15, 2.3, 0.4, fill=TEAL, radius=0.2, text="KESIMPULAN", size=12, color=WHITE, bold=True)
txt(sl, cx + 0.35, 3.72, cwd - 0.7, 0.85, "+0,16 s.d. +1,14 ms", size=34, color=WHITE, bold=True)
txt(sl, cx + 0.35, 4.65, cwd - 0.7, 0.45, "Tambahan waktu dari AI", size=17, color=TEAL_L, bold=True)
txt(sl, cx + 0.35, 5.28, cwd - 0.7, 1.35,
    "Hampir tidak terasa! Kedipan mata manusia saja ~300 ms. AI berjalan terpisah di belakang layar.",
    size=14.5, color=SAND, ls=1.2)

card(sl, cx, 7.25, cwd, 3.3, line=TEAL, lw=1.5)
txt(sl, cx + 0.35, 7.52, cwd - 0.7, 0.35, "KAPASITAS LAYANAN (10 USER)", size=13, color=SLATE, bold=True)
txt(sl, cx + 0.35, 8.0, cwd - 0.7, 0.85, "102,5 req / dtk", size=38, color=TEAL, bold=True)
txt(sl, cx + 0.35, 9.0, cwd - 0.7, 1.2,
    "Hampir setara dengan WAF CRS saja (103,2 req/dtk). Website tetap responsif meski beban meningkat.",
    size=14, color=NAVY, ls=1.2)
notes(sl, "CONTEKAN BICARA SLIDE 12:\n"
      "Slide ini menjawab rumusan masalah terakhir: apakah memasang Hybrid WAF membuat website Rolepath jadi lambat?\n"
      "Kami membandingkan 3 kondisi: Tanpa WAF, WAF CRS saja, dan Hybrid WAF lengkap, dengan mengirim 100 request pada beban 1, 5, dan 10 pengguna bersamaan.\n"
      "Cara bacanya sederhana: lihat batang biru (CRS saja) dan batang hijau (Hybrid WAF). Tingginya hampir sama persis! "
      "Pada 1 pengguna, waktu tunggu hanya naik 0,16 milidetik (dari 23,54 ke 23,70 ms). Pada 10 pengguna pun tambahan dari AI hanya 1,14 milidetik. "
      "Sebagai gambaran, kedipan mata manusia saja 300 milidetik, jadi tambahan 1 milidetik sama sekali tidak terasa. "
      "Kapasitas layanannya juga tetap tinggi di kisaran 102 request per detik pada beban 10 pengguna.")

# =====================================================================
# SLIDE 14 — Langkah Selanjutnya & 3 Hal yang Diminta ACC (Ultra-Clean!)
sl = S[13]
header(sl, "PENUTUP  |  PROGRES REVISI & PERMOHONAN ACC BIMBINGAN 2", "Langkah Selanjutnya & Keputusan Bimbingan",
       "Seluruh revisi Bimbingan 1 telah selesai — mohon ACC untuk melanjutkan BAB III–V.")

# Top-Left: M6 Clean
card(sl, L, 2.85, 8.15, 3.85, line=NAVY, lw=1.5)
box(sl, L + 0.32, 3.12, 1.4, 0.4, fill=NAVY, radius=0.2, text="TAHAP M6", size=12, color=WHITE, bold=True)
txt(sl, L + 1.9, 3.12, 6.0, 0.4, "Penyusunan Laporan TA", size=19, bold=True, anchor="m")
box(sl, L + 0.32, 3.82, 7.5, 1.1, fill=TEAL_BG, line=TEAL, lw=1.25, radius=0.12, align="l", inset=0.25,
    text=[("✓  BAB I & BAB II — Selesai & sudah dikirim", {"size": 16, "bold": True, "color": TEAL}),
          ("Lampiran bimbingan SITAMA juga sudah beres", {"size": 13, "color": NAVY})])
box(sl, L + 0.32, 5.15, 7.5, 1.2, fill=SOFT2, line=LINE, lw=1.25, radius=0.12, align="l", inset=0.25,
    text=[("→  Target Berikutnya: BAB III, IV & V", {"size": 16, "bold": True, "color": NAVY}),
          ("Dokumentasi sistem, hasil uji (termasuk AIT/CSIC), & kesimpulan", {"size": 13, "color": SLATE})])

# Top-Right: M7 Clean
rx13 = L + 8.5; rw13 = R - rx13
card(sl, rx13, 2.85, rw13, 3.85, line=TEAL, lw=1.5)
box(sl, rx13 + 0.32, 3.12, 1.4, 0.4, fill=TEAL, radius=0.2, text="TAHAP M7", size=12, color=WHITE, bold=True)
txt(sl, rx13 + 1.9, 3.12, rw13 - 2.2, 0.4, "Rencana Demo Sidang", size=19, bold=True, anchor="m")
demos = [("1", "Akses Normal (HTTP 200)", TEAL),
         ("2", "sqlmap Default → Blokir Layer 1", BRICK),
         ("3", "Scanner Tersamar → Blokir AI Req #16", BRICK),
         ("4", "Bukti Live di Dashboard SOC", NAVY)]
for i, (n, dt, dc) in enumerate(demos):
    y = 3.8 + i * 0.68
    circle(sl, rx13 + 0.35, y + 0.04, 0.46, dc, n, size=14)
    txt(sl, rx13 + 1.0, y, rw13 - 1.3, 0.54, dt, size=15, bold=True, anchor="m")

# Bottom: 3 Sleek ACC Cards
label(sl, L, 7.05, CW, "3 HAL YANG KAMI MOHON PERSETUJUAN (ACC) PAK KUWAT:", size=14, color=NAVY)
qs = [("ACC 1", "Dataset Sekunder", "Apakah hasil uji AIT V2 & CSIC 2010 sudah sesuai untuk masuk BAB IV?"),
      ("ACC 2", "Dashboard SOC", "Apakah tampilan SOC baru (Incident Queue, MITRE, Triage) sudah sesuai?"),
      ("ACC 3", "Lanjut BAB III–V", "Mohon ACC agar kami bisa langsung mulai menyusun BAB III sampai V.")]
qw = (CW - 0.6) / 3
for i, (tag, t, q) in enumerate(qs):
    x = L + i * (qw + 0.3)
    card(sl, x, 7.55, qw, 2.95, fill=WHITE, line=NAVY, lw=1.5)
    box(sl, x + 0.3, 7.85, 1.15, 0.4, fill=NAVY, radius=0.2, text=tag, size=12, color=WHITE, bold=True)
    txt(sl, x + 1.62, 7.82, qw - 1.85, 0.45, t, size=17.5, bold=True, anchor="m")
    txt(sl, x + 0.3, 8.55, qw - 0.6, 1.65, q, size=15.5, color=SLATE, ls=1.25)
notes(sl, "CONTEKAN BICARA SLIDE 14 (PENUTUP BIMBINGAN 2):\n"
      "Alhamdulillah seluruh masukan Bapak di bimbingan sebelumnya sudah kami kerjakan: lampiran SITAMA serta BAB I–II sudah dikirim, "
      "validasi eksternal dataset sekunder (AIT V2 & CSIC 2010) sudah selesai dengan hasil yang realistis, dan dashboard SIEM sudah ditingkatkan menjadi SOC.\n"
      "Hari ini kami mohon ACC Bapak untuk 3 hal di bawah agar kami bisa langsung fokus menulis BAB III sampai V dan persiapan demo sidang. Terima kasih, Pak.")

prs.save(OUT)
print("saved", OUT, "slides:", len(prs.slides))
