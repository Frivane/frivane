#!/usr/bin/env python3
"""Проверки полноты переводов ресурсов Android без сборки APK."""
from collections import Counter
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / 'android/app/src/main/res'


def strings(locale):
    rows = ET.parse(RES / locale / 'strings.xml').getroot().findall('string')
    keys = [row.attrib['name'] for row in rows]
    if len(keys) != len(set(keys)):
        raise ValueError('Повторяющийся ключ перевода')
    return {row.attrib['name']: ''.join(row.itertext()) for row in rows}


class LocalizationTests(unittest.TestCase):
    def test_all_locales_have_every_string_and_format_argument(self):
        base = strings('values')
        for locale in ('values-en', 'values-es'):
            with self.subTest(locale=locale):
                translated = strings(locale)
                self.assertEqual(set(base), set(translated))
                for key, value in translated.items():
                    self.assertTrue(value.strip(), key)
                    pattern = r'%(?:\d+\$)?[sdf]'
                    self.assertEqual(Counter(re.findall(pattern, base[key])),
                                     Counter(re.findall(pattern, value)), key)

    def test_spanish_covers_envelope_and_accessibility(self):
        es = strings('values-es')
        required = {key for key in strings('values')
                    if key != 'notification_channel'
                    and key.startswith(('fleet_', 'cd_', 'notification_', 'status_'))}
        self.assertTrue(required <= es.keys())
        for key in required:
            self.assertNotEqual(es[key], strings('values')[key], key)

    def test_visible_resources_use_product_name_and_plain_terms(self):
        for locale in ('values', 'values-en', 'values-es'):
            for key, value in strings(locale).items():
                with self.subTest(locale=locale, key=key):
                    self.assertNotRegex(value, r'(?i)AEGIS|зачисл|enroll|shared UID|общий UID|поставщик сборки|build distributor')


if __name__ == '__main__':
    unittest.main()
