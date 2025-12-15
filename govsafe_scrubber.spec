# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for GovSafe Scrubber
Build command: pyinstaller govsafe_scrubber.spec
"""

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, copy_metadata, collect_submodules

block_cipher = None

# Get the directory containing this spec file
SPEC_DIR = Path(SPECPATH)

# Collect all required packages
all_datas = []
all_binaries = []
all_hiddenimports = []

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
    'cryptography',
    'openpyxl',
    'jsonschema',
    'en_core_web_lg',  # spaCy language model - MUST be included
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
metadata_pkgs = ['streamlit', 'altair', 'pandas', 'pydantic', 'faker', 'presidio_analyzer']
for pkg in metadata_pkgs:
    try:
        all_datas += copy_metadata(pkg)
    except Exception:
        pass

# Include the main application file
all_datas += [
    (str(SPEC_DIR / 'scrubber.py'), '.'),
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
    'sklearn.utils._cython_blas',
    'sklearn.neighbors.typedefs',
    'sklearn.neighbors.quad_tree',
    'sklearn.tree._utils',
    # spaCy model imports
    'en_core_web_lg',
    'spacy.lang.en',
    'spacy.pipeline',
    'spacy.tokenizer',
    'thinc.backends.numpy_ops',
    'thinc.backends.ops',
]

a = Analysis(
    [str(SPEC_DIR / 'run_app.py')],
    pathex=[str(SPEC_DIR)],
    binaries=all_binaries,
    datas=all_datas,
    hiddenimports=all_hiddenimports,
    hookspath=[str(SPEC_DIR)],  # Include our custom hooks directory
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
    name='GovSafe_Scrubber',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # No console window
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,  # Add path to .ico file if you have one
)
