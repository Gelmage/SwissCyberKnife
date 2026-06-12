"""
Shared base class for the simple tool panels (Bettercap, Ettercap,
Responder, Driftnet).

Each subclass only declares:
  * log_method : name of the MainWindow logging method to use
  * commands   : list of (label, argv_template, tooltip)

argv_template is a list of tokens (NOT a string that gets split later, which
is what broke multi-word arguments such as bettercap's -eval "net.probe on").
The following placeholders are substituted at run time from the global inputs:

  {iface}      -> the interface chosen in the toolbar combo
  {target}     -> the global Target(s) field
  {ports}      -> the global Ports field
  {iface_arg}  -> expands to ["-iface", <iface>] for a real interface, or to
                  nothing when "any" is selected (used by bettercap, whose
                  -iface flag has no "any" value).
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QListWidget, QPushButton, QHBoxLayout,
    QListWidgetItem
)
from PyQt6.QtCore import Qt

from external_process_thread import ExternalProcessThread


class CommandListPanel(QWidget):
    log_method = "log"      # overridden by subclasses
    commands = []           # list of (label, argv_template, tooltip)

    def __init__(self, parent_main):
        super().__init__()
        self.parent_main = parent_main
        self.running_commands = {}
        self._init_ui()

    # ------------------------------------------------------------------ UI
    def _init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)

        self.list_widget = QListWidget()
        layout.addWidget(self.list_widget)

        for idx, (label, _template, tip) in enumerate(self.commands):
            item = QListWidgetItem()
            item.setToolTip(tip)
            item.setData(Qt.ItemDataRole.UserRole, idx)
            self.list_widget.addItem(item)

        self.list_widget.itemDoubleClicked.connect(self._on_double_clicked)

        btn_layout = QHBoxLayout()
        layout.addLayout(btn_layout)

        self.btn_run = QPushButton("Run Selected")
        self.btn_run.clicked.connect(self.run_selected)
        btn_layout.addWidget(self.btn_run)

        self.btn_stop = QPushButton("Stop Selected")
        self.btn_stop.clicked.connect(self.stop_selected)
        btn_layout.addWidget(self.btn_stop)

        self.refresh_labels()

    def refresh_labels(self):
        """Re-render each row so it reflects the currently selected interface."""
        for row in range(self.list_widget.count()):
            item = self.list_widget.item(row)
            idx = item.data(Qt.ItemDataRole.UserRole)
            label, template, _tip = self.commands[idx]
            argv = self._render(template)
            item.setText(f"{label}  —  {' '.join(argv)}")

    # ------------------------------------------------------------ helpers
    def _log(self, message: str):
        getattr(self.parent_main, self.log_method)(message)

    def _render(self, template):
        """Substitute placeholders and return a concrete argv list."""
        iface = self.parent_main.get_global_interface()
        target = self.parent_main.get_global_target()
        ports = self.parent_main.get_global_ports()

        argv = []
        for tok in template:
            if tok == "{iface_arg}":
                if iface and iface != "any":
                    argv.extend(["-iface", iface])
                continue
            tok = (tok.replace("{iface}", iface)
                      .replace("{target}", target)
                      .replace("{ports}", ports))
            argv.append(tok)
        return argv

    def _template_for_item(self, item):
        idx = item.data(Qt.ItemDataRole.UserRole)
        return self.commands[idx][1]

    # ------------------------------------------------------------- actions
    def _on_double_clicked(self, item):
        if not item:
            return
        argv = self._render(self._template_for_item(item))
        key = " ".join(argv)
        if key in self.running_commands:
            self.stop_command(key)
        else:
            self.run_command(argv)

    def run_selected(self):
        item = self.list_widget.currentItem()
        if not item:
            self._log("No command selected.")
            return
        self.run_command(self._render(self._template_for_item(item)))

    def stop_selected(self):
        item = self.list_widget.currentItem()
        if not item:
            self._log("No command selected.")
            return
        key = " ".join(self._render(self._template_for_item(item)))
        if key in self.running_commands:
            self.stop_command(key)
        else:
            self._log(f"'{key}' not running.")

    def _pre_run_check(self, argv):
        """Hook for subclasses to validate before launching.
        Return an error message to block the run, or None to allow it."""
        return None

    def run_command(self, argv):
        key = " ".join(argv)
        if key in self.running_commands:
            self._log(f"'{key}' is already running.")
            return

        error = self._pre_run_check(argv)
        if error:
            self._log(error)
            return

        self._log(f"[*] Starting: {key}")
        thread = ExternalProcessThread(argv)
        thread.output_signal.connect(self._log)
        thread.finished_signal.connect(
            lambda code, k=key: self.on_command_finished(code, k)
        )
        thread.start()
        self.running_commands[key] = thread

    def stop_command(self, key):
        thr = self.running_commands.get(key)
        if thr:
            self._log(f"[*] Stopping: {key}")
            thr.stop()
            del self.running_commands[key]
        else:
            self._log(f"No thread found for '{key}'")

    def on_command_finished(self, exit_code, key):
        if key in self.running_commands:
            del self.running_commands[key]
        self._log(f"[+] '{key}' finished (exit code {exit_code}).")
