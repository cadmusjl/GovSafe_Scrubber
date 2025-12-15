"""
GovSafe Scrubber LITE - PyInstaller Entry Point
This wrapper script launches the Streamlit application as a standalone executable.
"""

import sys
import os
import multiprocessing

# CRITICAL: Must be called before any other code on Windows with PyInstaller
if __name__ == "__main__":
    multiprocessing.freeze_support()

import threading
import webbrowser
import time
import urllib.request
import urllib.error
from pathlib import Path

def get_app_path():
    """Get the path to the main application file."""
    if getattr(sys, 'frozen', False):
        base_path = Path(sys._MEIPASS)
    else:
        base_path = Path(__file__).parent

    return base_path / "scrubber_lite.py"

def open_browser(url, timeout=10, poll_interval=0.5):
    """Poll the server and open browser once it responds."""
    if os.environ.get('GOVSAFE_LITE_BROWSER_OPENED') == '1':
        return

    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            response = urllib.request.urlopen(url, timeout=1)
            if response.status == 200:
                os.environ['GOVSAFE_LITE_BROWSER_OPENED'] = '1'
                webbrowser.open(url)
                return
        except (urllib.error.URLError, urllib.error.HTTPError, OSError):
            pass
        time.sleep(poll_interval)

    os.environ['GOVSAFE_LITE_BROWSER_OPENED'] = '1'
    webbrowser.open(url)

def main():
    """Main entry point for the packaged application."""
    import streamlit.web.cli as stcli

    app_path = get_app_path()

    # Use a different port than the Enterprise version to avoid conflicts
    sys.argv = [
        "streamlit",
        "run",
        str(app_path),
        "--server.headless=true",
        "--server.port=8502",
        "--browser.gatherUsageStats=false",
        "--global.developmentMode=false",
        "--server.fileWatcherType=none",
    ]

    if os.environ.get('GOVSAFE_LITE_BROWSER_OPENED') != '1':
        browser_thread = threading.Thread(
            target=open_browser,
            args=("http://localhost:8502",),
            daemon=True
        )
        browser_thread.start()

    sys.exit(stcli.main())

if __name__ == "__main__":
    main()
