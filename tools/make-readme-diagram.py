"""Builds the README traffic diagram (animated SVG, no scripts) from the site's
"How traffic passes the DPI barrier" scheme. One file per language."""
import sys
from pathlib import Path

NEON, DANGER, MASK, CARD, BG, INK, MUTED = "#00eddb", "#ff4a5d", "#006469", "#03172c", "#030d1e", "#e3f6f7", "#89abb6"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"
SANS = "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif"

L = {
    "en": dict(brain=("Adaptive", "brain"), device="Device", server="Your server", internet="Internet",
               sees="DPI sees", masks=["browser HTTP/3", "an ordinary website", "a video call"],
               blocked="blocked → switching", raw="Real packet", masked="Disguised", dpi="DPI / TSPU",
               packets="Packets", status="Protected", soon="soon", route="route",
               steps=["Observe", "Recognise failure", "Choose a transport", "Disguise", "Connect", "Remember"],
               title="How traffic passes the DPI barrier"),
    "ru": dict(brain=("Адаптивный", "мозг"), device="Устройство", server="Свой сервер", internet="Интернет",
               sees="DPI видит", masks=["браузер HTTP/3", "обычный сайт", "видеозвонок"],
               blocked="блокировка → переключение", raw="Реальный пакет", masked="Замаскирован", dpi="DPI / ТСПУ",
               packets="Пакеты", status="Защищено", soon="скоро", route="маршрут",
               steps=["Наблюдать", "Распознать сбой", "Выбрать транспорт", "Замаскировать", "Подключиться", "Запомнить"],
               title="Как трафик проходит барьер DPI"),
    "es": dict(brain=("Cerebro", "adaptativo"), device="Dispositivo", server="Tu servidor", internet="Internet",
               sees="El DPI ve", masks=["navegador HTTP/3", "un sitio web normal", "una videollamada"],
               blocked="bloqueo → cambio", raw="Paquete real", masked="Disfrazado", dpi="DPI / TSPU",
               packets="Paquetes", status="Protegido", soon="pronto", route="ruta",
               steps=["Observar", "Reconocer el fallo", "Elegir transporte", "Disfrazar", "Conectar", "Recordar"],
               title="Cómo el tráfico cruza la barrera DPI"),
}

ROUTES = ["HTTP/3", "TLS 1.3"]  # carriers in the release; WebRTC is not built yet
STEP_SECS, MASK_SECS = 1.5, 6.0


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, s, size, color, font=MONO, weight=600, anchor="middle"):
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" fill="{color}" font-family="{font}" '
            f'font-size="{size}" font-weight="{weight}">{esc(s)}</text>')


def slot(i, n, total):
    """Discrete opacity animation: visible only during slot i of n."""
    vals = ";".join("1" if k == i else "0" for k in range(n))
    times = ";".join(f"{k / n:.4f}" for k in range(n))
    return (f'<animate attributeName="opacity" calcMode="discrete" values="{vals}" keyTimes="{times}" '
            f'dur="{total}s" repeatCount="indefinite"/>')


def build(lang):
    t = L[lang]
    o = []
    o.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 640" width="1200" height="640" '
             f'role="img" aria-label="{esc(t["title"])}">')
    o.append(f"<title>{esc(t['title'])}</title>")
    o.append("<style>@keyframes pulse{50%{opacity:.5}}@keyframes spin{to{transform:rotate(360deg)}}"
             ".pulse{transform-origin:600px 300px;animation:pulse 3s ease-in-out infinite}"
             ".spin{transform-origin:600px 300px;animation:spin 20s linear infinite}"
             "@media (prefers-reduced-motion:reduce){.pulse,.spin{animation:none}}</style>")
    o.append(f'<defs><filter id="glow"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/>'
             f'<feMergeNode in="SourceGraphic"/></feMerge></filter>'
             f'<radialGradient id="brainG"><stop offset="0%" stop-color="{NEON}" stop-opacity="0.55"/>'
             f'<stop offset="100%" stop-color="{NEON}" stop-opacity="0"/></radialGradient>'
             f'<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" '
             f'stroke="{NEON}" stroke-opacity="0.06"/></pattern></defs>')
    # panel
    o.append(f'<rect x="1" y="1" width="1198" height="638" rx="20" fill="#06172a" stroke="{NEON}" stroke-opacity="0.18"/>')
    o.append('<rect x="1" y="1" width="1198" height="638" rx="20" fill="url(#grid)"/>')
    # routes
    o.append(f'<path id="r0" d="M150 300 C 300 300, 420 90, 600 90 S 860 160, 880 200 S 960 300, 1010 300" fill="none" '
             f'stroke="{NEON}" stroke-opacity="0.9" stroke-width="2.5" filter="url(#glow)"/>')
    o.append(f'<path d="M150 300 C 320 300, 460 300, 600 300 S 820 300, 880 300 S 960 300, 1010 300" fill="none" '
             f'stroke="{NEON}" stroke-opacity="0.18" stroke-width="1.5" stroke-dasharray="6 8"/>')
    o.append(f'<path id="r2" d="M150 300 C 300 300, 420 510, 600 510 S 860 440, 880 400 S 960 300, 1010 300" fill="none" '
             f'stroke="{DANGER}" stroke-opacity="0.7" stroke-width="1.5" stroke-dasharray="6 8"/>')
    o.append(f'<path d="M1070 300 H1116" stroke="{NEON}" stroke-opacity="0.6" stroke-width="2"/>')
    # packets on the protected route: real packet turns into a disguised one halfway
    for k in range(5):
        b = f"{k * 0.52:.2f}s"
        mo = f'<animateMotion dur="2.6s" begin="{b}" repeatCount="indefinite"><mpath href="#r0"/></animateMotion>'
        o.append(f'<circle r="4" fill="{NEON}" filter="url(#glow)" opacity="0">{mo}'
                 f'<animate attributeName="opacity" values="1;1;0;0" keyTimes="0;0.48;0.5;1" dur="2.6s" begin="{b}" '
                 f'repeatCount="indefinite"/></circle>')
        o.append(f'<rect x="-9" y="-6" width="18" height="12" rx="3" fill="{MASK}" stroke="{NEON}" opacity="0">{mo}'
                 f'<animate attributeName="opacity" values="0;0;1;1" keyTimes="0;0.48;0.5;1" dur="2.6s" begin="{b}" '
                 f'repeatCount="indefinite"/></rect>')
    # blocked packets stop at the barrier
    for k in range(3):
        o.append(f'<circle r="4" fill="{DANGER}" opacity="0"><set attributeName="opacity" to="1" begin="{k * 0.5}s"/>'
                 f'<animateMotion dur="1.6s" begin="{k * 0.5}s" repeatCount="indefinite" keyPoints="0;0.72" keyTimes="0;1" '
                 f'calcMode="linear"><mpath href="#r2"/></animateMotion></circle>')
    # transport nodes around the brain
    nodes = [(470, 150, "TLS 1.3"), (600, 120, "HTTP/3"), (730, 150, "MASQUE"),
             (470, 450, "WebRTC"), (600, 480, "CDN"), (730, 450, t["packets"])]
    total_mask = MASK_SECS * len(ROUTES)
    for x, y, label in nodes:
        o.append(f'<line x1="600" y1="300" x2="{x}" y2="{y}" stroke="{NEON}" stroke-opacity="0.2"/>')
        o.append(f'<rect x="{x - 52}" y="{y - 18}" width="104" height="36" rx="8" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.5"/>')
        if label in ROUTES:
            i = ROUTES.index(label)
            o.append(f'<g opacity="0"><line x1="600" y1="300" x2="{x}" y2="{y}" stroke="{NEON}" stroke-opacity="0.8" stroke-width="2"/>'
                     f'<rect x="{x - 52}" y="{y - 18}" width="104" height="36" rx="8" fill="#044b59" stroke="{NEON}"/>'
                     f'{slot(i, len(ROUTES), total_mask)}</g>')
        o.append(text(x, y + 5, label, 15, INK))
    # brain
    o.append(f'<circle class="pulse" cx="600" cy="300" r="118" fill="url(#brainG)" opacity="0.55"/>')
    o.append(f'<circle class="spin" cx="600" cy="300" r="92" fill="none" stroke="{NEON}" stroke-opacity="0.3" stroke-dasharray="3 6"/>')
    pts = [(600, 208), (679.67, 254), (679.67, 346), (600, 392), (520.32, 346), (520.32, 254)]
    n = len(pts)
    total_steps = STEP_SECS * n
    for i, (x, y) in enumerate(pts):
        o.append(f'<circle cx="{x}" cy="{y}" r="6" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.8"/>')
        o.append(text(x, y + 3.5, str(i + 1), 9, NEON, weight=700))
        o.append(f'<g opacity="0"><circle cx="{x}" cy="{y}" r="9" fill="{NEON}"/>{text(x, y + 3.5, str(i + 1), 9, BG, weight=700)}'
                 f'{slot(i, n, total_steps)}</g>')
    o.append(f'<circle cx="600" cy="300" r="64" fill="#033848" stroke="{NEON}" filter="url(#glow)"/>')
    o.append(text(600, 292, t["brain"][0], 16, INK, SANS))
    o.append(text(600, 313, t["brain"][1], 16, INK, SANS))
    for i, s in enumerate(t["steps"]):
        o.append(f'<g opacity="0">{text(600, 336, s, 11 if len(s) > 14 else 12, NEON, weight=400)}{slot(i, n, total_steps)}</g>')
    # device
    o.append(f'<rect x="40" y="220" width="120" height="150" rx="14" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.5"/>')
    o.append(f'<rect x="72" y="240" width="56" height="86" rx="7" fill="none" stroke="{NEON}" stroke-opacity="0.7"/>')
    o.append(f'<circle cx="100" cy="316" r="3" fill="{NEON}"/>')
    o.append(text(100, 354, t["device"], 15, INK))
    for x, p in [(52, "Linux"), (100, "macOS"), (148, "Android")]:
        o.append(f'<rect x="{x - 22}" y="384" width="44" height="22" rx="6" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.5"/>')
        o.append(text(x, 399, p, 10, NEON))
    # platforms in development: dimmed, dashed, marked "soon"
    for x, p in [(46, "Windows"), (100, "OpenWrt"), (154, "RPi")]:
        o.append(f'<rect x="{x - 25}" y="412" width="50" height="22" rx="6" fill="none" stroke="{MUTED}" '
                 f'stroke-opacity="0.6" stroke-dasharray="3 3"/>')
        o.append(text(x, 427, p, 10, MUTED, weight=400))
    o.append(text(100, 452, t["soon"], 11, MUTED, weight=400))
    # DPI barrier
    o.append(f'<rect x="866" y="140" width="28" height="320" rx="6" fill="{DANGER}" fill-opacity="0.12" stroke="{DANGER}" stroke-opacity="0.7"/>')
    o.append(f'<rect x="860" y="190" width="40" height="20" rx="4" fill="{NEON}" fill-opacity="0.5" stroke="{NEON}" stroke-opacity="0.6"/>')
    o.append(f'<rect x="860" y="290" width="40" height="20" rx="4" fill="none" stroke="{NEON}" stroke-opacity="0.6"/>')
    o.append(f'<rect x="860" y="390" width="40" height="20" rx="4" fill="{DANGER}" fill-opacity="0.5" stroke="{DANGER}" stroke-opacity="0.6"/>')
    o.append(text(880, 105, t["dpi"], 15, DANGER))
    for i, m in enumerate(t["masks"][:len(ROUTES)]):
        o.append(f'<g opacity="0">{text(880, 126, t["sees"] + ": " + m, 12, NEON, weight=400)}{slot(i, len(ROUTES), total_mask)}</g>')
    o.append(text(880, 490, t["blocked"], 12, DANGER, weight=400))
    # server and internet
    o.append(f'<rect x="1010" y="240" width="60" height="120" rx="8" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.5"/>')
    for y in (265, 295, 325):
        o.append(f'<line x1="1022" y1="{y}" x2="1058" y2="{y}" stroke="{NEON}" stroke-opacity="0.7"/>')
    o.append(text(1040, 384, t["server"], 15, INK))
    o.append(f'<circle cx="1150" cy="300" r="34" fill="{CARD}" stroke="{NEON}" stroke-opacity="0.5"/>')
    o.append(f'<ellipse cx="1150" cy="300" rx="14" ry="34" fill="none" stroke="{NEON}" stroke-opacity="0.6"/>')
    o.append(f'<line x1="1116" y1="300" x2="1184" y2="300" stroke="{NEON}" stroke-opacity="0.6"/>')
    o.append(text(1150, 356, t["internet"], 15, INK))
    # legend and status
    o.append('<g transform="translate(40 560)">')
    o.append(f'<circle cx="6" cy="0" r="4" fill="{NEON}"/>{text(18, 4, t["raw"], 12, MUTED, weight=400, anchor="start")}')
    lx = 18 + 8 * len(t["raw"]) + 24
    o.append(f'<rect x="{lx}" y="-6" width="18" height="12" rx="3" fill="{MASK}" stroke="{NEON}"/>'
             f'{text(lx + 26, 4, t["masked"], 12, MUTED, weight=400, anchor="start")}')
    bx = lx + 26 + 8 * len(t["masked"]) + 24
    o.append(f'<circle cx="{bx}" cy="0" r="4" fill="{DANGER}"/>{text(bx + 12, 4, t["blocked"], 12, MUTED, weight=400, anchor="start")}')
    o.append("</g>")
    o.append(f'<circle cx="46" cy="600" r="5" fill="{NEON}" filter="url(#glow)"/>')
    for i, r in enumerate(ROUTES):
        o.append(f'<g opacity="0">{text(60, 605, t["status"] + " · " + t["route"] + " " + r, 14, INK, anchor="start", weight=500)}'
                 f'{slot(i, len(ROUTES), total_mask)}</g>')
    o.append("</svg>")
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for lang in L:
        (out / f"how-it-works.{lang}.svg").write_text(build(lang), encoding="utf-8")
        print(lang, (out / f"how-it-works.{lang}.svg").stat().st_size)
