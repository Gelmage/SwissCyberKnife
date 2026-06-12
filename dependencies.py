"""
Runtime dependency checking and installation for Swiss Cyber Knife.

The GUI itself needs PyQt6, which must already be present for any of this to
import -- that is handled by install.sh. This module covers the external CLI
tools the panels shell out to, detects any that are missing on launch, and
offers to install them via apt.
"""

import os
import shutil

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QPlainTextEdit, QPushButton, QLabel,
    QMessageBox
)

from external_process_thread import ExternalProcessThread

# tool binary -> apt package providing it
REQUIRED_TOOLS = {
    "nmap": "nmap",
    "bettercap": "bettercap",
    "ettercap": "ettercap-text-only",
    "responder": "responder",
    "driftnet": "driftnet",
}


def missing_tools():
    """Return {binary: apt_package} for every required tool not on PATH."""
    return {
        binary: pkg
        for binary, pkg in REQUIRED_TOOLS.items()
        if shutil.which(binary) is None
    }


class InstallDialog(QDialog):
    """Modal dialog that runs `apt-get install` for the given packages and
    streams the output live."""

    def __init__(self, packages, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Installing dependencies")
        self.resize(700, 400)
        self.packages = packages
        self.thread = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(
            "Installing: " + ", ".join(packages) + "\n"
            "This uses apt and requires an internet connection."
        ))

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output)

        btn_row = QHBoxLayout()
        layout.addLayout(btn_row)
        self.btn_start = QPushButton("Install Now")
        self.btn_start.clicked.connect(self._start)
        btn_row.addWidget(self.btn_start)
        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self.reject)
        btn_row.addWidget(self.btn_close)

    def _start(self):
        self.btn_start.setEnabled(False)
        cmd = "apt-get update && apt-get install -y " + " ".join(self.packages)
        self.output.appendPlainText(f"$ {cmd}\n")
        self.thread = ExternalProcessThread(["bash", "-c", cmd])
        self.thread.output_signal.connect(self.output.appendPlainText)
        self.thread.finished_signal.connect(self._finished)
        self.thread.start()

    def _finished(self, exit_code):
        if exit_code == 0:
            self.output.appendPlainText("\n[+] Installation finished successfully.")
            self.accept()
        else:
            self.output.appendPlainText(
                f"\n[!] apt exited with code {exit_code}. "
                "Install the packages manually and relaunch."
            )
            self.btn_start.setEnabled(True)


def ensure_dependencies(parent=None):
    """Check for missing tools and offer to install them.

    Returns True if all tools are present (either already or after a
    successful install), False if some are still missing.
    """
    missing = missing_tools()
    if not missing:
        return True

    tool_lines = "\n".join(f"  - {b} (apt: {p})" for b, p in missing.items())
    reply = QMessageBox.question(
        parent,
        "Missing tools",
        "The following tools are not installed:\n\n"
        f"{tool_lines}\n\n"
        "Install them now with apt?",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.Yes,
    )
    if reply != QMessageBox.StandardButton.Yes:
        return False

    if os.geteuid() != 0:
        QMessageBox.warning(
            parent,
            "Root required",
            "Installing packages requires root. Relaunch with sudo, or run "
            "./install.sh, then start the program again.",
        )
        return False

    dialog = InstallDialog(sorted(set(missing.values())), parent)
    dialog.exec()

    # Re-check after the install attempt.
    return not missing_tools()
