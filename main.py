#!/usr/bin/env python3
import sys
import os

from PyQt6.QtWidgets import QApplication
from main_window import MainWindow
from dependencies import ensure_dependencies


def ensure_privileges():
    """
    If not running as root, relaunch with sudo (preserving the environment so
    the GUI can still reach the X/Wayland display).
    Remove this if you already run it with 'sudo python3 main.py'.
    """
    if os.geteuid() != 0:
        print("Re-launching with sudo for root privileges...")
        os.execvp('sudo', ['sudo', '-E', sys.executable] + sys.argv)


if __name__ == "__main__":
    ensure_privileges()
    app = QApplication(sys.argv)

    # Check for the external CLI tools and offer to install any that are
    # missing before the main window appears.
    ensure_dependencies()

    window = MainWindow()
    window.show()
    sys.exit(app.exec())
