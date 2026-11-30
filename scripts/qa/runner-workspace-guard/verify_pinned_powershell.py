#!/usr/bin/python3 -I
"""Fail closed unless the dedicated Linux runner has the pinned pwsh tree."""
from __future__ import annotations

import importlib.util
from pathlib import Path

SOURCE = Path(__file__).with_name('install_pinned_powershell.py')
spec = importlib.util.spec_from_file_location('aegis_pinned_powershell', SOURCE)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)

installer.validate_install()
print('dedicated runner pinned PowerShell ' + installer.VERSION + ': PASS')
