"""
Build script for GovSafe Scrubber executable
Run this script to build the standalone .exe file.
"""

import subprocess
import sys
import os
from pathlib import Path

def main():
    """Build the executable using PyInstaller."""

    # Get the directory of this script
    script_dir = Path(__file__).parent
    os.chdir(script_dir)

    print("=" * 60)
    print("GovSafe Scrubber - Build Script")
    print("=" * 60)

    # Check if PyInstaller is installed
    try:
        import PyInstaller
        print(f"[OK] PyInstaller version: {PyInstaller.__version__}")
    except ImportError:
        print("[!] PyInstaller not found. Installing...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])
        print("[OK] PyInstaller installed")

    # Build options
    print("\n[*] Starting build process...")
    print("[*] This may take several minutes...\n")

    # Option 1: Use the spec file (recommended)
    build_cmd = [
        sys.executable,
        "-m", "PyInstaller",
        "--clean",
        "--noconfirm",
        "govsafe_scrubber.spec"
    ]

    # Alternative: Build without spec file
    # build_cmd = [
    #     sys.executable,
    #     "-m", "PyInstaller",
    #     "--onefile",
    #     "--name=GovSafe_Scrubber",
    #     "--clean",
    #     "--noconfirm",
    #     "--add-data=scrubber.py;.",
    #     "--hidden-import=streamlit.web.cli",
    #     "--hidden-import=streamlit.runtime.scriptrunner",
    #     "--collect-all=streamlit",
    #     "--collect-all=presidio_analyzer",
    #     "--collect-all=presidio_anonymizer",
    #     "--collect-all=faker",
    #     "--collect-all=spacy",
    #     "--collect-all=altair",
    #     "--collect-all=pydeck",
    #     "--additional-hooks-dir=.",
    #     "run_app.py"
    # ]

    try:
        subprocess.check_call(build_cmd)
        print("\n" + "=" * 60)
        print("[SUCCESS] Build completed!")
        print("=" * 60)
        print(f"\nExecutable location: {script_dir / 'dist' / 'GovSafe_Scrubber.exe'}")
        print("\nTo run the application:")
        print("  1. Navigate to the 'dist' folder")
        print("  2. Double-click 'GovSafe_Scrubber.exe'")
        print("  3. Open http://localhost:8501 in your browser")

    except subprocess.CalledProcessError as e:
        print(f"\n[ERROR] Build failed with error code: {e.returncode}")
        print("\nTroubleshooting tips:")
        print("  1. Make sure all dependencies are installed")
        print("  2. Try running: pip install --upgrade pyinstaller")
        print("  3. Check for antivirus interference")
        print("  4. Run with administrator privileges")
        sys.exit(1)

if __name__ == "__main__":
    main()
