#!/usr/bin/env python3
"""The Russian friends guide names real menu items and leaks nothing.

Every quoted interface name must exist in the macOS menu sources, except the
macOS system names listed below. A diagnostic command must not print journal
lines, and the guide holds no addresses.
"""

from pathlib import Path
import ipaddress
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs/user/ru/README.md"
MENU_SOURCES = (
    ROOT / "tools/macos/aegis-network-extension/src/bin/host/menu_app.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_model.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_flow.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_flow/process.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_model/parsing.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_model/certificate.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_model/explain.rs",
    ROOT / "tools/macos/aegis-network-extension/src/menu_l10n.rs",
)
# macOS names the app does not print itself.
SYSTEM_NAMES = {"Загрузок"}
# Menu lines newer than the historical snapshot. The guide marks each with its
# first version, and each must exist in the current menu sources.
LATER_NAMES = {
    "Защита была выключена: трафик заблокирован": "0.3.52",
    "Подключение отклонено: трафик заблокирован": "0.3.52",
}
QUOTED = re.compile(r"«((?:[^«»]|«[^«»]*»)*)»")


def guide_text() -> str:
    return GUIDE.read_text(encoding="utf-8")


def shell_lines(text: str) -> list[str]:
    lines, inside = [], False
    for line in text.splitlines():
        if line.startswith("```"):
            inside = not inside
            continue
        if inside:
            lines.append(line.strip())
    return lines


class RussianGuide(unittest.TestCase):
    def test_every_quoted_name_is_in_the_menu_sources(self):
        menu = "\n".join(path.read_text(encoding="utf-8") for path in MENU_SOURCES)
        names = {match.group(1) for match in QUOTED.finditer(guide_text())}
        self.assertGreater(len(names), 30)
        missing = sorted(
            name for name in names - SYSTEM_NAMES - set(LATER_NAMES) if name not in menu)
        self.assertEqual(missing, [])

    def test_later_names_are_marked_and_are_in_the_current_menu(self):
        menu = "\n".join(path.read_text(encoding="utf-8") for path in MENU_SOURCES)
        for name, version in LATER_NAMES.items():
            self.assertIn(f"«{name}» (с версии {version})", guide_text())
            self.assertIn(f'"{name}"', menu)

    def test_status_commands_print_no_journal_lines(self):
        text = guide_text()
        status = [line for line in shell_lines(text) if "systemctl" in line and " status " in line]
        self.assertTrue(status)
        for line in status:
            self.assertRegex(line, r"(--lines=0|-n 0)\b", line)
        for inline in re.findall(r"`([^`]*systemctl[^`]* status [^`]*)`", text):
            self.assertRegex(inline, r"(--lines=0|-n 0)\b", inline)
        self.assertNotIn("sudo aegis-client", text)
        self.assertFalse([line for line in shell_lines(text) if line.startswith("journalctl")])

    def test_no_address_literals(self):
        for token in re.findall(r"[0-9A-Fa-f:.]{7,}", guide_text()):
            token = token.strip(".:")
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            self.fail("address literal in the guide: " + token)

    def test_the_guide_explains_saving_diagnostics_to_the_desktop(self):
        text = guide_text()
        for phrase in (
            "«Сохранить диагностику…»",
            "«Сохранить диагностику на Рабочий стол?»",
            "«Сохранить»",
            "«Диагностика сохранена»",
            "«Диагностика не сохранена»",
            "«Файл с сегодняшним именем уже есть на Рабочем столе. AEGIS его не перезаписал.»",
            "«Это имя на Рабочем столе — ссылка. AEGIS по ней не перешёл и ничего не записал.»",
            "«AEGIS не смог записать файл на Рабочий стол и ничего там не оставил.»",
            "AEGIS-диагностика-",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertIn("«Скопировать диагностику»", text)
        # The first save asks macOS for the Desktop folder; a refusal there
        # reads like any other write failure unless the guide says so.
        self.assertIn("доступ к папке «Рабочий стол»", text)
        self.assertLess(
            text.index("«Скопировать диагностику»"),
            text.index("«Сохранить диагностику…»"),
        )

    def test_the_guide_names_local_network_for_build_54(self):
        text = guide_text()
        for phrase in (
            "«Локальная сеть»",
            "«Переподключиться, чтобы применить?»",
            "«Переподключиться»",
            "«Отменить»",
            "«Конфигурация VPN изменилась. Обновите состояние и повторите.»",
            "сборка 54",
            "SHA-256",
            "30 суток",
            "семь суток",
            "lan_access",
        ):
            self.assertIn(phrase, text, phrase)
        # Own-server is not in this candidate's menu.
        self.assertNotIn("Свой сервер", text)


if __name__ == "__main__":
    unittest.main()
