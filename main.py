#!/usr/bin/env python3
import sys
import os
import logging
from PyQt6.QtWidgets import QApplication, QMessageBox, QWidget
from main_window import MainWindow
from privilege_manager import PrivilegeManager
from database_manager import DatabaseManager
import re
from logging_config import configure_logging

# Configure logging
configure_logging()
logger = logging.getLogger('Main')

def show_message(parent: QWidget, title: str, message: str, icon: QMessageBox.Icon):
    """Show a message box with the given parameters"""
    msg = QMessageBox(parent)
    msg.setIcon(icon)
    msg.setWindowTitle(title)
    msg.setText(message)
    msg.exec()

def ensure_privileges():
    """
    Ensure the application has the necessary privileges and handle them securely.
    """
    temp_widget = QWidget()
    if not PrivilegeManager.is_running_as_root():
        logger.warning("Not running as root, attempting to relaunch with sudo...")
        try:
            os.execvp('sudo', ['sudo', sys.executable] + sys.argv)
        except Exception as e:
            logger.error(f"Failed to relaunch with sudo: {e}")
            show_message(temp_widget, "Privilege Error",
                        "This application requires root privileges.\n"
                        "Please run with sudo or as root.",
                        QMessageBox.Icon.Critical)
            sys.exit(1)
    else:
        logger.info("Running with root privileges")
        status = PrivilegeManager.get_privilege_status()
        logger.info(f"Initial privilege status: {status}")
    # No privilege drop attempt

if __name__ == "__main__":
    try:
        app = QApplication(sys.argv)  # Create QApplication FIRST
        ensure_privileges()
        window = MainWindow()
        print(f"[INFO] Database path: {window.db.db_path}")
        if os.geteuid() == 0:
            print("[WARNING] You are running as root. The database will be created in /root/.config/swisscyberknife/database.sqlite. Run as your normal user to use your home directory.")
        window.show()
        sys.exit(app.exec())
    except Exception as e:
        logger.error(f"Application error: {e}")
        # Create temporary widget for error message
        temp_widget = QWidget()
        show_message(temp_widget, "Application Error",
                    f"An error occurred: {str(e)}\n"
                    "Please check the logs for details.",
                    QMessageBox.Icon.Critical)
        sys.exit(1)
