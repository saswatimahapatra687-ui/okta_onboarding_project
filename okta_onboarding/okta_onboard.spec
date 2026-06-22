# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for okta_onboard.exe
# Build: pyinstaller okta_onboard.spec

block_cipher = None

a = Analysis(
    ["run_okta.py"],
    pathex=["."],
    binaries=[],
    datas=[],
    hiddenimports=[
        "okta_onboarding",
        "okta_onboarding.client",
        "okta_onboarding.saml",
        "okta_onboarding.oidc",
        "okta_onboarding.assignments",
        "okta_onboarding.reporter",
        "dotenv",
        "rich",
        "rich.console",
        "rich.table",
        "rich.panel",
        "xml.etree.ElementTree",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="okta_onboard",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
