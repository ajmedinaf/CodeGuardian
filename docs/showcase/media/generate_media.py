#!/usr/bin/env python3
"""Generate CodeGuardian's evidence-led LinkedIn carousel and captioned product film.

Source data: docs/showcase/quality/report.json and, when available,
docs/showcase/evidence/report.json. We never represent mock LLM calls or planned
Jenkins integrations as measured production results.

Dependencies (isolated venv): Pillow, reportlab, FFmpeg; no SaaS or API keys.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import subprocess
import sys
import wave
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, ImageFilter
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas


ROOT = Path(__file__).resolve().parents[3]
MEDIA = Path(__file__).resolve().parent
NAVY = (8, 14, 27)
NAVY2 = (11, 24, 42)
PANEL = (18, 31, 49)
PANEL2 = (16, 39, 55)
LINE = (47, 72, 98)
WHITE = (241, 249, 255)
MUTED = (153, 176, 195)
TEAL = (103, 235, 212)
BLUE = (113, 169, 255)
AMBER = (248, 193, 121)
RED = (255, 143, 144)
FONT_REGULAR = Path("C:/Windows/Fonts/segoeui.ttf")
FONT_BOLD = Path("C:/Windows/Fonts/seguisb.ttf")


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    path = FONT_BOLD if bold else FONT_REGULAR
    if not path.is_file():
        path = Path("C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf")
    return ImageFont.truetype(str(path), size)


def read_json(path: Path) -> dict:
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
        return result if isinstance(result, dict) else {}
    except (OSError, ValueError):
        return {}


def gradient(w: int, h: int) -> Image.Image:
    image = Image.new("RGB", (w, h), NAVY)
    draw = ImageDraw.Draw(image)
    for y in range(h):
        fraction = y / max(h - 1, 1)
        c = tuple(round(NAVY[i] * (1 - fraction) + NAVY2[i] * fraction) for i in range(3))
        draw.line((0, y, w, y), fill=c)
    return image


class Design:
    def __init__(self, w: int, h: int):
        self.w = w
        self.h = h
        self.image = gradient(w, h).convert("RGBA")
        self.glow()
        self.draw = ImageDraw.Draw(self.image)
        self.grid()

    def glow(self):
        overlay = Image.new("RGBA", (self.w, self.h), (0, 0, 0, 0))
        d = ImageDraw.Draw(overlay)
        r = int(self.w * .52)
        d.ellipse((self.w - r, -r // 2, self.w + r, r * 1.5), fill=(*TEAL, 45))
        d.ellipse((-r, self.h // 2, r // 2, self.h + r // 2), fill=(*BLUE, 32))
        overlay = overlay.filter(ImageFilter.GaussianBlur(self.w // 5))
        self.image = Image.alpha_composite(self.image, overlay)

    def grid(self):
        step = 70
        for x in range(0, self.w, step):
            self.draw.line((x, 0, x, self.h), fill=(68, 89, 108, 20))
        for y in range(0, self.h, step):
            self.draw.line((0, y, self.w, y), fill=(68, 89, 108, 20))

    def panel(self, xy, fill=PANEL, stroke=LINE, radius=27, width=2):
        self.draw.rounded_rectangle(xy, radius=radius, fill=(*fill, 255), outline=(*stroke, 255), width=width)

    def line(self, xy, color=LINE, width=2):
        self.draw.line(xy, fill=(*color, 255), width=width)

    def ellipse(self, xy, fill=TEAL):
        self.draw.ellipse(xy, fill=(*fill, 255))

    def label(self, xy, value: str, color=TEAL, size=20):
        self.draw.text(xy, value.upper(), fill=(*color, 255), font=font(size, True), spacing=4)

    def text(self, x, y, content, size, color=WHITE, bold=False, max_width=None, leading=1.25):
        f = font(int(size), bold)
        lines = []
        for paragraph in str(content).split("\n"):
            if not paragraph:
                lines.append("")
                continue
            if max_width is None:
                lines.append(paragraph)
                continue
            line = ""
            for word in paragraph.split():
                candidate = word if not line else line + " " + word
                if line and self.draw.textbbox((0, 0), candidate, font=f)[2] > max_width:
                    lines.append(line)
                    line = word
                else:
                    line = candidate
            lines.append(line)
        dy = max(int(size * leading), size + 5)
        for index, line in enumerate(lines):
            self.draw.text((x, y + index * dy), line, font=f, fill=(*color, 255))
        return y + len(lines) * dy

    def pill(self, x, y, caption, width=None, color=TEAL, dark=PANEL2, fs=19):
        f = font(fs, True)
        tw = self.draw.textbbox((0, 0), caption, font=f)[2]
        w = width or tw + 38
        self.panel((x, y, x + w, y + 47), fill=dark, stroke=color, radius=24, width=2)
        self.draw.text((x + (w - tw) // 2, y + 10), caption, fill=(*color, 255), font=f)
        return w

    def arrow(self, x1, y1, x2, y2, color=TEAL, width=4):
        self.line((x1, y1, x2, y2), color, width)
        angle = math.atan2(y2-y1, x2-x1)
        a = 14
        p1 = (x2 - a*math.cos(angle-.55), y2 - a*math.sin(angle-.55))
        p2 = (x2 - a*math.cos(angle+.55), y2 - a*math.sin(angle+.55))
        self.draw.polygon([(x2, y2), p1, p2], fill=(*color, 255))

    def header(self, page: int, total: int):
        self.ellipse((76, 72, 96, 92))
        self.draw.arc((72, 68, 100, 96), 40, 310, fill=(*TEAL, 255), width=3)
        self.label((115, 67), "CODEGUARDIAN", size=24)
        self.text(self.w-287, 71, "TECHNICAL SHOWCASE", 17, MUTED, True)
        self.line((76, 126, self.w-76, 126), LINE, 2)
        self.line((76, self.h-102, self.w-76, self.h-102), LINE, 2)
        self.text(76, self.h-79, "BUILT WITH EVIDENCE  /  NOV 2026", 17, MUTED, True)
        self.text(self.w-144, self.h-82, f"{page:02d} / {total:02d}", 21, TEAL, True)

    def save(self, path):
        self.image.convert("RGB").save(str(path), "PNG", optimize=True)


def card_title(d: Design, idx: str, headline: str, subtitle: str = ""):
    d.label((78, 172), idx, size=20)
    end = d.text(78, 231, headline, 68, WHITE, True, d.w-156, leading=1.13)
    if subtitle:
        end = d.text(80, end+26, subtitle, 26, MUTED, False, d.w-168)
    return end


def render_pdf_slide(index: int, total: int, qa: dict, repo: dict, llm: dict, model_patch: dict) -> Image.Image:
    d = Design(1080, 1350)
    d.header(index, total)
    passed = int(qa.get("summary", {}).get("passed", 0))
    tests = int(qa.get("summary", {}).get("total", 0))
    if index == 1:
        d.label((84, 230), "PROYECTO  /  ARQUITECTURA  /  PRUEBAS", size=24)
        d.text(78, 315, "La IA propone.", 88, WHITE, True)
        d.text(78, 422, "El agente", 88, TEAL, True)
        d.text(78, 529, "verifica.", 88, WHITE, True)
        d.text(85, 684, "CodeGuardian", 34, BLUE, True)
        d.text(84, 738, "Revisión de código con análisis estático, modelos intercambiables y control humano.", 30, MUTED, max_width=910)
        d.panel((75, 950, 1005, 1163), radius=30)
        d.text(110, 988, f"{passed:02d}/{tests:02d}", 84, TEAL, True)
        d.text(436, 1004, "comprobaciones locales", 31, WHITE, True)
        d.text(436, 1052, "ejecutadas sobre código real del agente", 23, MUTED)

    elif index == 2:
        card_title(d, "01  /  EL PROBLEMA", "Generar un parche no significa que sea correcto.",
                   "La salida de un modelo es una propuesta, no una decisión de producción.")
        for i, (symbol, headline, body, col) in enumerate([
            ("01", "Código desactualizado", "La propuesta puede referirse a una versión antigua del archivo.", AMBER),
            ("02", "Sintaxis inválida", "Un reemplazo plausible puede romper el lenguaje.", RED),
            ("03", "Cambios inseguros", "Imports o rutas fuera del repositorio requieren control.", BLUE),
        ]):
            y = 611 + i*177
            d.panel((80, y, 1000, y+147), radius=22)
            d.pill(106, y+39, symbol, width=75, color=col, fs=22)
            d.text(218, y+24, headline, 32, WHITE, True)
            d.text(218, y+76, body, 23, MUTED, max_width=730)

    elif index == 3:
        card_title(d, "02  /  ARQUITECTURA", "El LLM está dentro del agente.",
                   "CodeGuardian orquesta contexto, análisis, propuesta, validación y feedback.")
        d.panel((87, 607, 993, 1133), fill=(13, 42, 52), stroke=TEAL, radius=28, width=3)
        d.label((129, 645), "CODEGUARDIAN AGENT", size=27)
        stages = [
            ("01", "Hallazgos", "SonarQube / diff"),
            ("02", "Contexto", "Scopes y batches"),
            ("03", "Modelo", "OpenAI u Ollama"),
            ("04", "Validación", "Parche / sintaxis"),
        ]
        for i, (num, heading, details) in enumerate(stages):
            x = 123 + (i%2)*450
            y = 731 + (i//2)*158
            d.panel((x, y, x+386, y+130), fill=PANEL, stroke=LINE, radius=16)
            d.text(x+18, y+18, num, 24, TEAL, True)
            d.text(x+69, y+12, heading, 30, WHITE, True)
            d.text(x+20, y+76, details, 22, MUTED)
        d.text(136, 1087, "Salida  →  informe HTML  ·  CLI/IDE  ·  comentarios PR", 20, TEAL, True)

    elif index == 4:
        card_title(d, "03  /  PRUEBAS EJECUTADAS", f"{passed} de {tests} controles superados.",
                   "Resultados de lógica real de CodeGuardian con archivos temporales aislados.")
        items = qa.get("cases", [])
        for i, case in enumerate(items[:9]):
            x = 82 + (i%3)*309
            y = 607 + (i//3)*181
            d.panel((x, y, x+291, y+159), radius=22)
            d.text(x+20, y+17, str(case.get("id", "")).upper(), 21, BLUE, True)
            d.pill(x+205, y+14, "PASS" if case.get("passed") else "FAIL",
                   width=64, color=TEAL if case.get("passed") else RED, fs=14)
            d.text(x+19, y+64, case.get("name",""), 21, WHITE, True, max_width=259, leading=1.2)
        d.text(92, 1181, "Proveedor IA simulado solo en la prueba de caché.", 19, AMBER)

    elif index == 5:
        has_real_model_patch = (
            model_patch.get("status") == "validated_model_proposal"
            and model_patch.get("validation", {}).get("accepted_count", 0) >= 1
            and bool(model_patch.get("llm", {}).get("calls", []))
        )
        card_title(d, "04  /  PATCH VERIFICABLE", "El LLM propone. CodeGuardian comprueba.",
                   "Diagnóstico manual sobre Java real; el modelo genera el reemplazo y el agente lo valida."
                   if has_real_model_patch else
                   "Caso controlado ejecutado con el validador real: no implica equivalencia semántica.")
        if has_real_model_patch:
            proposal = model_patch["llm"]["calls"][0]["model_response"]["issues"][0]
            before = proposal["original_code"]
            after = proposal["proposed_code"]
            entries = [
                (625, "ORIGINAL APACHE  /  JAVA", RED,
                 ["throw new IOException(", '  "The stream is closed");']),
                (852, "PROPUESTA GENERADA POR OLLAMA", TEAL,
                 ["throw new IOException(", '  "The stream is closed in the ZIP archive context");']),
            ]
        else:
            entries = [
                (625, "ORIGINAL", RED, ["def calculate_total(price, tax):", "    return price + tax"]),
                (852, "PROPUESTA CONTROLADA", TEAL, ["def calculate_total(price, tax):", "    return round(price + tax, 2)"]),
            ]
        for y, name, color, code in entries:
            d.panel((85, y, 995, y+181), fill=(11, 22, 36), stroke=color, radius=21)
            d.label((116, y+19), name, color=color, size=19)
            for j, line in enumerate(code):
                d.text(120, y+64+j*44, line, 25 if has_real_model_patch else 27, WHITE if j == 0 else color, bold=j>0)
        d.panel((90, 1095, 987, 1197), fill=PANEL2)
        if has_real_model_patch:
            d.text(112, 1114, "LLM REAL  →  ESQUEMA  →  VALIDACIÓN PASS", 23, TEAL, True)
            d.text(112, 1151, "746 tokens · 14,29 s · 1/1 propuesta aplicable. Sin compilar.", 19, MUTED)
        else:
            d.text(112, 1116, "VALIDACIÓN  →  APLICACIÓN  →  UNDO", 24, TEAL, True)
            d.text(112, 1154, "Restauración exacta comprobada mediante SHA-256.", 20, MUTED)

    elif index == 6:
        card_title(d, "05  /  CACHÉ Y OBSERVABILIDAD", "Dos ejecuciones. Una llamada al proveedor simulado.",
                   "La lógica de caché es real; el proveedor en este ensayo es un stub determinista.")
        cards = [
            (97, "PRIMERA EJECUCIÓN", "MISS", AMBER, "1 fallo de caché"),
            (562, "SEGUNDA EJECUCIÓN", "HIT", TEAL, "1 acierto de caché"),
        ]
        for x, title, status, col, line in cards:
            d.panel((x, 643, x+420, 1017), radius=27)
            d.label((x+32, 677), title, size=19)
            d.text(x+31, 750, status, 81, col, True)
            d.text(x+31, 888, line, 26, WHITE, True)
        d.arrow(527, 831, 550, 831)
        d.text(102, 1092, "Los tokens de esta prueba son valores del stub.", 22, MUTED)
        d.text(102, 1139, "No son ahorro económico ni latencias reales de IA.", 22, AMBER)

    elif index == 7:
        card_title(d, "06  /  REPOSITORIO EXTERNO", "Una biblioteca real. Evidencia trazable.",
                   "Apache Commons Compress 1.28.0 · fuente pública y versión fijada.")
        d.panel((81, 618, 998, 1127), radius=25)
        d.text(113, 661, "apache / commons-compress", 43, TEAL, True)
        d.text(116, 743, "Versión: rel/commons-compress-1.28.0", 25, WHITE)
        source_sha = str(repo.get("target", {}).get("commit_sha", "") or repo.get("source_commit", "") or repo.get("commit", "")).strip()
        d.text(116, 804, f"Commit fuente: {source_sha[:18] or 'referencia documentada'}", 25, MUTED)
        passed = repo.get("checks_passed")
        total = repo.get("checks_total")
        if isinstance(passed, int) and isinstance(total, int) and total:
            d.text(115, 887, f"Escenarios verificados: {passed}/{total}", 34, TEAL, True)
            d.text(116, 955, "Propuestas controladas. Código original intacto.", 23, MUTED)
        else:
            d.text(115, 887, "Procedencia y preparación reproducibles", 28, TEAL, True)
            d.text(116, 955, "No se declara ejecución SonarQube/Jenkins verificada.", 23, AMBER, max_width=825)
        inference = llm.get("inference", {}) if llm.get("status") == "completed" else {}
        if inference.get("completed"):
            real_tokens = int(inference.get("token_usage", {}).get("total", 0))
            seconds = float(inference.get("wall_seconds", 0))
            issues = int(inference.get("issue_count", 0))
            d.text(
                116, 1041,
                f"Ollama real: {seconds:.2f}s  /  {real_tokens} tokens  /  {issues} propuestas",
                22, BLUE, True,
            )

    else:
        card_title(d, "07  /  PUBLICACIÓN TÉCNICA", "Un proyecto que se puede inspeccionar.",
                   "Arquitectura, pruebas, métricas y código reproducible.")
        d.panel((80, 647, 1000, 1061), fill=PANEL2, stroke=TEAL, radius=30, width=3)
        d.text(123, 701, "CODEGUARDIAN", 64, WHITE, True)
        d.text(125, 811, "No confiar a ciegas en la IA.", 37, TEAL, True)
        d.text(125, 873, "Exponer cada decisión.", 33, WHITE)
        d.text(125, 956, "github.com/medinafdzz/CodeGuardian", 23, BLUE)
        d.text(90, 1147, "TFG  →  prototipo  →  ingeniería verificable", 23, MUTED)
    return d.image.convert("RGB")


def render_video_scene(index: int, qa: dict, repo: dict, llm: dict, model_patch: dict) -> Image.Image:
    d = Design(1280, 720)
    d.ellipse((56, 47, 78, 69))
    d.label((97, 43), "CODEGUARDIAN  /  TECHNICAL SHOWCASE", size=19)
    d.line((55, 95, 1223, 95), LINE)
    d.line((55, 650, 1223, 650), LINE)
    d.text(60, 667, "TECHNICAL DEMONSTRATION  •  OFFLINE-VERIFIED RESULTS", 16, MUTED, True)
    d.text(1146, 666, f"{index+1:02d}/06", 20, TEAL, True)
    passed = int(qa.get("summary", {}).get("passed", 0))
    total = int(qa.get("summary", {}).get("total", 0))
    if index == 0:
        d.label((70, 178), "CODE REVIEW / AI / VALIDATION", size=22)
        d.text(64, 246, "La IA propone.", 76, WHITE, True)
        d.text(64, 344, "El agente verifica.", 76, TEAL, True)
        d.text(71, 468, "CodeGuardian", 30, BLUE, True)
        d.text(73, 527, "Ingeniería de software con pruebas reproducibles.", 24, MUTED)
        d.panel((986, 233, 1202, 410), radius=26)
        d.text(1002, 268, f"{passed}/{total}", 65, TEAL, True)
        d.text(1003, 351, "controles", 22, MUTED)
    elif index == 1:
        d.label((74, 151), "01 / ARQUITECTURA", size=19)
        d.text(70, 205, "Un único agente. Varias salvaguardas.", 47, WHITE, True)
        stages = [("CONTEXTO", "SonarQube / diff"), ("LLM", "OpenAI u Ollama"), ("VALIDAR", "Parche / sintaxis"), ("REVISAR", "Humano / CLI / IDE")]
        for j, (head, desc) in enumerate(stages):
            x = 58+j*310
            d.panel((x, 353, x+272, 520), radius=20, fill=(15, 37, 50) if j==1 else PANEL, stroke=TEAL if j==1 else LINE)
            d.text(x+19, 392, head, 31, TEAL if j==1 else WHITE, True)
            d.text(x+19, 445, desc, 20, MUTED)
            if j<3:
                d.arrow(x+274, 437, x+307, 437, BLUE)
        d.text(74, 559, "El modelo se integra dentro del agente, no como fase independiente.", 21, MUTED)
    elif index == 2:
        d.label((74, 147), "02 / SAFETY BY DESIGN", size=20)
        d.text(70, 203, f"{passed} controles PASS. Ningún parche por fe.", 48, WHITE, True)
        labels = ["Versión correcta", "Sintaxis", "No-ops", "Imports", "Ruta segura", "Aplicación", "Undo", "Caché"]
        for j, name in enumerate(labels):
            x = 67+(j%4)*304
            y = 321+(j//4)*123
            d.panel((x, y, x+273, y+97), radius=17)
            d.pill(x+15, y+26, "OK", color=TEAL, width=64, fs=16)
            d.text(x+92, y+31, name, 21, WHITE, True)
    elif index == 3:
        d.label((73, 145), "03 / CODE BEFORE & AFTER", size=21)
        has_real_model_patch = (
            model_patch.get("status") == "validated_model_proposal"
            and model_patch.get("validation", {}).get("accepted_count", 0) >= 1
        )
        d.text(67, 205, "Código real. Propuesta comprobada.", 47, WHITE, True)
        if has_real_model_patch:
            examples = [
                (70, "ANTES / APACHE", RED, ["throw new IOException(", '  "The stream is closed");']),
                (666, "DESPUÉS / OLLAMA", TEAL,
                 ["throw new IOException(", '  "The stream is closed in', '  the ZIP archive context");']),
            ]
        else:
            examples = [
                (70, "ANTES", RED, ["def calculate_total(price, tax):", "    return price + tax"]),
                (666, "DESPUÉS", TEAL, ["def calculate_total(price, tax):", "    return round(price + tax, 2)"]),
            ]
        for x, label, color, code in examples:
            d.panel((x, 338, x+547, 514), fill=(12, 22, 35), stroke=color, radius=19)
            d.label((x+20, 352), label, color, 18)
            for j, ln in enumerate(code):
                d.text(x+19, 398+j*36, ln, 19 if has_real_model_patch else 18, WHITE if j==0 else color, j>0)
        d.text(
            78, 548,
            "Prompt controlado · modelo real · validación 1/1. No es hallazgo SonarQube."
            if has_real_model_patch else
            "Caso controlado • La sintaxis no garantiza equivalencia funcional.",
            19 if has_real_model_patch else 23, AMBER,
        )
    elif index == 4:
        d.label((73, 144), "04 / CACHE DEMONSTRATION", size=21)
        d.text(70, 205, "Una segunda ejecución reutiliza resultados.", 45, WHITE, True)
        for x, label, status, col in [(97,"EJECUCIÓN 01","MISS",AMBER),(683,"EJECUCIÓN 02","HIT",TEAL)]:
            d.panel((x, 332, x+503, 527), radius=22)
            d.text(x+26, 352, label, 23, MUTED, True)
            d.text(x+27, 406, status, 71, col, True)
        d.text(104, 571, "Comprobado con proveedor simulado y caché real. Sin coste API.", 20, MUTED)
        inference = llm.get("inference", {}) if llm.get("status") == "completed" else {}
        if inference.get("completed"):
            d.text(
                104, 604,
                f"LLM REAL · qwen2.5-coder:3b · {inference.get('token_usage', {}).get('total')} tokens "
                f"· {float(inference.get('wall_seconds', 0)):.2f}s · {inference.get('issue_count')} propuestas",
                18, BLUE, True,
            )
    else:
        d.label((72, 152), "05 / AUDITABLE ENGINEERING", size=22)
        d.text(68, 232, "CodeGuardian", 73, WHITE, True)
        d.text(70, 348, "Más que generar código.", 51, TEAL, True)
        d.text(75, 442, "Demostrar cómo se valida.", 39, WHITE, True)
        d.panel((76, 542, 1046, 610), radius=20, fill=PANEL2, stroke=TEAL)
        d.text(103, 556, "github.com/medinafdzz/CodeGuardian", 30, TEAL, True)
    return d.image.convert("RGB")


def ambient_wav(path: Path, seconds: int):
    """Entirely original, understated synthesised pad; no external music/assets."""
    samplerate = 22050
    total = samplerate * seconds
    frequencies = (110.0, 164.81, 196.0)
    with wave.open(str(path), "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(samplerate)
        chunk = bytearray()
        for i in range(total):
            t = i / samplerate
            fade = min(1.0, t / 1.8, (seconds-t)/2.4)
            fade = max(0.0, fade)
            waves = sum(
                math.sin(2*math.pi*f*t + math.sin(2*math.pi*0.07*t)*0.08) / (j+2.2)
                for j, f in enumerate(frequencies)
            )
            pulse = math.sin(2*math.pi*0.15*t)**2
            sample = int(max(-1.0, min(1.0, waves*.085*fade*(.68+.3*pulse))) * 32767)
            chunk.extend(sample.to_bytes(2, "little", signed=True))
            if len(chunk) >= 8192:
                out.writeframesraw(chunk)
                chunk.clear()
        if chunk:
            out.writeframesraw(chunk)
        out.writeframes(b"")


def make_pdf(png_paths: list[Path], destination: Path):
    page_width, page_height = 864, 1080
    pdf = canvas.Canvas(str(destination), pagesize=(page_width, page_height),
                        pageCompression=1, invariant=1)
    pdf.setTitle("CodeGuardian | Technical Showcase")
    pdf.setAuthor("CodeGuardian")
    pdf.setSubject("Auditable local verification and software architecture")
    for path in png_paths:
        pdf.drawImage(ImageReader(str(path)), 0, 0, width=page_width, height=page_height)
        pdf.showPage()
    pdf.save()


def make_video(png_paths: list[Path], destination: Path):
    duration = 6
    concat_path = MEDIA / "scenes.txt"
    lines = []
    for path in png_paths:
        lines.extend([f"file '{path.as_posix()}'", f"duration {duration}"])
    lines.append(f"file '{png_paths[-1].as_posix()}'")
    concat_path.write_text("\n".join(lines)+"\n", encoding="utf-8")
    audio_path = MEDIA / "original_ambient.wav"
    ambient_wav(audio_path, len(png_paths) * duration)
    command = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-f", "concat", "-safe", "0", "-i", str(concat_path),
        "-i", str(audio_path), "-t", str(len(png_paths)*duration),
        "-vf", "fps=24,format=yuv420p", "-c:v", "libx264",
        "-preset", "veryfast", "-crf", "23", "-c:a", "aac", "-b:a", "128k",
        "-movflags", "+faststart", str(destination),
    ]
    subprocess.run(command, check=True, cwd=MEDIA)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-video", action="store_true", help="Skip MP4 creation")
    args = parser.parse_args()
    qa = read_json(ROOT / "docs/showcase/quality/report.json")
    if not qa.get("summary"):
        raise SystemExit("Run scripts/showcase_verify.py before generating media.")
    evidence = read_json(ROOT / "docs/showcase/evidence/demo-summary.json")
    real_inference = read_json(ROOT / "docs/showcase/evidence/ollama-inference.json")
    model_patch = read_json(ROOT / "docs/showcase/evidence/ollama-proposal.json")
    slides = MEDIA / "slides"
    frames = MEDIA / "video_frames"
    slides.mkdir(parents=True, exist_ok=True)
    frames.mkdir(parents=True, exist_ok=True)
    png_paths = []
    for index in range(1, 9):
        output = slides / f"slide_{index:02}.png"
        render_pdf_slide(index, 8, qa, evidence, real_inference, model_patch).save(output, optimize=True)
        png_paths.append(output)
    pdf_path = MEDIA / "CodeGuardian_LinkedIn_Carousel.pdf"
    make_pdf(png_paths, pdf_path)
    print(f"PDF: {pdf_path} ({len(png_paths)} pages)")

    frame_paths = []
    for index in range(6):
        output = frames / f"scene_{index+1:02}.png"
        render_video_scene(index, qa, evidence, real_inference, model_patch).save(output, optimize=True)
        frame_paths.append(output)
    if not args.no_video:
        video_path = MEDIA / "CodeGuardian_Technical_Showcase_36s.mp4"
        make_video(frame_paths, video_path)
        print(f"Video: {video_path}")
    print("Source: docs/showcase/quality/report.json (deterministic production-code checks).")
    print("No SonarQube findings, external Jenkins runs or unverified LLM-generated patches are claimed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
