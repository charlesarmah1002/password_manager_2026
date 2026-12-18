# -*- mode: python ; coding: utf-8 -*-

import sys
from pathlib import Path

compat_dll = Path(sys.base_prefix) / "abi3t-compat" / "python3t.dll"
binaries = [(str(compat_dll), ".")] if compat_dll.is_file() else []

a = Analysis(
    ['password_manager.py'],
    pathex=[],
    binaries=binaries,
    datas=[('logo.ico', '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='password_manager',
    icon='logo.ico',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
