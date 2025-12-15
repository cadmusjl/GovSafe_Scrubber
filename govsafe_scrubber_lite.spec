# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for GovSafe Scrubber LITE
Build command: pyinstaller govsafe_scrubber_lite.spec
"""

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, copy_metadata, collect_submodules

block_cipher = None

SPEC_DIR = Path(SPECPATH)

all_datas = []
all_binaries = []
all_hiddenimports = []

# Packages needed for lite version (same as full, since we need spaCy/Presidio)
packages = [
    'streamlit',
    'altair',
    'pandas',
    'numpy',
    'pyarrow',
    'pydeck',
    'tornado',
    'PIL',
    'presidio_analyzer',
    'presidio_anonymizer',
    'faker',
    'spacy',
    'thinc',
    'pydantic',
    'pydantic_core',
    'en_core_web_lg',
    'cryptography',  # Required by presidio_anonymizer
]

for pkg in packages:
    try:
        datas, binaries, hiddenimports = collect_all(pkg)
        all_datas += datas
        all_binaries += binaries
        all_hiddenimports += hiddenimports
    except Exception as e:
        print(f"Warning: Could not collect {pkg}: {e}")

# Add metadata
metadata_pkgs = ['streamlit', 'altair', 'pandas', 'pydantic', 'faker', 'presidio_analyzer', 'en_core_web_lg']
for pkg in metadata_pkgs:
    try:
        all_datas += copy_metadata(pkg)
    except Exception:
        pass

# Include the lite application file
all_datas += [
    (str(SPEC_DIR / 'scrubber_lite.py'), '.'),
]

# Additional hidden imports
all_hiddenimports += [
    'streamlit.web.cli',
    'streamlit.web.server',
    'streamlit.runtime',
    'streamlit.runtime.scriptrunner',
    'streamlit.runtime.caching',
    'streamlit.components.v1',
    'tornado.platform.asyncio',
    'pandas.io.formats.style',
    'en_core_web_lg',
    'spacy.lang.en',
    'spacy.pipeline',
    'spacy.tokenizer',
    'thinc.backends.numpy_ops',
    'thinc.backends.ops',
]

a = Analysis(
    [str(SPEC_DIR / 'run_app_lite.py')],
    pathex=[str(SPEC_DIR)],
    binaries=all_binaries,
    datas=all_datas,
    hiddenimports=all_hiddenimports,
    hookspath=[str(SPEC_DIR)],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'matplotlib',
        'tkinter',
        'PyQt5',
        'PyQt6',
        'PySide2',
        'PySide6',
        'IPython',
        'jupyter',
        'notebook',
        # cryptography is required by presidio_anonymizer internally
        'openpyxl',      # Not needed for lite version (CSV only)
    ],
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
    name='GovSafe_Scrubber_LITE',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
