#!/usr/bin/env python3
"""Непоставляемый генератор ресурсов Frivane. Запускать только на mac-builder."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / 'android/app/src/main/res'
MAC = ROOT / 'tools/macos/aegis-network-extension/resources'
DENSITIES = {'mdpi': 1, 'hdpi': 1.5, 'xhdpi': 2, 'xxhdpi': 3, 'xxxhdpi': 4}
NS = '{http://www.w3.org/2000/svg}'
ANDROID = 'http://schemas.android.com/apk/res/android'
BACKGROUND = '#000A14'


def paths(monochrome=False):
    source = ET.parse(ROOT / 'assets/branding/frivane-mark.svg').getroot()
    result = []
    for path in source.findall(NS + 'path'):
        opacity = '1' if monochrome else path.get('opacity', '1')
        color = '#FFFFFF' if monochrome else '#00EDDB'
        result.append(f'<path d="{path.get("d")}" fill="{color}" opacity="{opacity}"/>')
    return ''.join(result)


def svg(size, scale, *, mono=False, background=False, round_icon=False):
    backdrop = ''
    if background:
        backdrop = (f'<circle cx="{size/2}" cy="{size/2}" r="{size/2}" fill="{BACKGROUND}"/>'
                    if round_icon else f'<rect width="{size}" height="{size}" fill="{BACKGROUND}"/>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
            f'viewBox="0 0 {size} {size}">{backdrop}'
            f'<g transform="translate({size/2} {size/2}) scale({scale}) translate(-34 -36)">'
            f'{paths(mono)}</g></svg>')


def raster(output, artwork, size, temp):
    output.parent.mkdir(parents=True, exist_ok=True)
    source = temp / 'render.svg'
    source.write_text(artwork)
    subprocess.run(['/usr/bin/sips', '-s', 'format', 'png', '-z', str(size), str(size),
                    str(source), '--out', str(output)], check=True, stdout=subprocess.DEVNULL)


def vector(name, size, scale):
    offset = size / 2
    data = ''.join(f'        <path android:fillColor="#FFFFFF" android:pathData="{p.get("d")}"/>\n'
                   for p in ET.parse(ROOT / 'assets/branding/frivane-mark.svg').getroot().findall(NS+'path'))
    return (f'<?xml version="1.0" encoding="utf-8"?>\n'
            f'<!-- Создан tools/generate-frivane-icons.py из знака Frivane. -->\n'
            f'<vector xmlns:android="{ANDROID}" android:width="{size}dp" android:height="{size}dp" '
            f'android:viewportWidth="{size}" android:viewportHeight="{size}">\n'
            f'    <group android:translateX="{offset - 34*scale:g}" android:translateY="{offset - 36*scale:g}" '
            f'android:scaleX="{scale}" android:scaleY="{scale}">\n{data}    </group>\n</vector>\n')


def android(temp):
    for density, factor in DENSITIES.items():
        for name, dp, scale, backdrop, circular in (
            ('ic_launcher_foreground', 108, .94, False, False),
            ('ic_launcher', 48, .64, True, False),
            ('ic_launcher_round', 48, .64, True, True),
        ):
            raster(RES / f'mipmap-{density}/{name}.png',
                   svg(dp, scale, background=backdrop, round_icon=circular), round(dp*factor), temp)
        raster(RES / f'drawable-{density}/frivane_mark.png', svg(96, 1.4), round(96*factor), temp)
    for name, size, scale in (('ic_stat_frivane', 24, .38), ('ic_launcher_monochrome', 108, .94)):
        (RES / f'drawable/{name}.xml').write_text(vector(name, size, scale))


def mac(temp):
    iconset = temp / 'AppIcon.iconset'
    iconset.mkdir()
    for size in (16, 32, 128, 256, 512):
        for multiplier, suffix in ((1, ''), (2, '@2x')):
            pixels = size * multiplier
            # Тот же знак в нейтральном поле, без добавления новых деталей.
            raster(iconset / f'icon_{size}x{size}{suffix}.png',
                   svg(64, .82, background=True).replace(
                       '<rect width="64" height="64"',
                       '<rect x="2" y="2" rx="13" width="60" height="60"'), pixels, temp)
    MAC.mkdir(parents=True, exist_ok=True)
    subprocess.run(['/usr/bin/iconutil', '-c', 'icns', str(iconset), '-o', str(MAC/'AppIcon.icns')], check=True)
    # Шаблон AppKit: оба контура непрозрачные. Состояния различаются заполнением.
    for name in ('disconnected', 'connected', 'busy', 'setup', 'attention', 'blocked', 'expired', 'renewing'):
        body = paths(True)
        if name != 'connected':
            width, dash, opacity = {
                'disconnected': (3.5, '', '1'),
                'busy': (3.5, '4 2', '1'),
                'setup': (2, '', '.65'),
                'attention': (5, '', '1'),
                'blocked': (5, '1 2', '1'),
                'expired': (5, '4 2', '1'),
                'renewing': (2, '1 2', '1'),
            }[name]
            stroke = f'fill="none" stroke="#FFFFFF" stroke-width="{width}" opacity="{opacity}"'
            if dash:
                stroke += f' stroke-dasharray="{dash}"'
            body = body.replace(' opacity="1"', '').replace('fill="#FFFFFF"', stroke)
        art = (f'<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 64 64">'
               f'<g transform="translate(32 32) scale(.92) translate(-34 -36)">{body}</g></svg>')
        for factor, suffix in ((1, ''), (2, '@2x')):
            raster(MAC / f'frivane-{name}{suffix}.png', art, 18*factor, temp)
    digest = hashlib.sha256((MAC/'AppIcon.icns').read_bytes()).hexdigest()
    assembler = MAC.parent/'assemble-unsigned.py'
    text = re.sub(r"APP_ICON_SHA256 = '[0-9a-f]{64}'", f"APP_ICON_SHA256 = '{digest}'", assembler.read_text())
    assembler.write_text(text)
    print('AppIcon SHA-256:', digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform', choices=('android', 'mac'), required=True)
    args = parser.parse_args()
    if not Path('/usr/bin/sips').is_file():
        parser.error('Нужен системный sips на mac-builder; установка зависимостей не выполняется.')
    with tempfile.TemporaryDirectory(prefix='frivane-icons-') as name:
        temp = Path(name)
        raster(ROOT/'assets/branding/frivane-mark.png', svg(64, 1), 512, temp)
        (ROOT/'assets/branding/aegis-mark.png').write_bytes((ROOT/'assets/branding/frivane-mark.png').read_bytes())
        (android if args.platform == 'android' else mac)(temp)


if __name__ == '__main__':
    main()
