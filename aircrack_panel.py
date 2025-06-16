from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QTreeWidget, QTreeWidgetItem,
    QPushButton, QLineEdit, QHBoxLayout, QComboBox, QGroupBox, QListWidget, QProgressDialog, QLabel, QInputDialog
)
from PyQt6.QtCore import Qt
import subprocess
import re
import shutil
from external_process_thread import ExternalProcessThread

class AircrackPanel(QWidget):
    """
    Aircrack-ng suite panel for wireless auditing.
    Provides command launcher, interface selection, command history, and output log.
    """
    def __init__(self, parent_main):
        super().__init__()
        self.parent_main = parent_main
        self.process_thread = None
        self.aircrack_output_buffer = []
        self.wireless_interfaces = []
        self.interface_threads = []
        self.setToolTip(
            "Aircrack-ng is a suite of tools for auditing wireless networks. "
            "It can capture WiFi traffic, perform attacks, and attempt to recover encryption keys."
        )
        if not self.is_tool_available('aircrack-ng'):
            self.init_ui()
            self.setDisabled(True)
            if self.parent_main:
                self.parent_main.log_aircrack("The 'aircrack-ng' binary is not installed or not in your PATH. Please install Aircrack-ng to use this panel.")
            return
        self.detect_wireless_interfaces()
        self.init_ui()

    def detect_wireless_interfaces(self):
        # Simple detection: list interfaces with 'iw dev'
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True)
            interfaces = re.findall(r'Interface ([\w\d]+)', result.stdout)
            self.wireless_interfaces = interfaces
        except Exception:
            self.wireless_interfaces = []

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)

        # Interface selection
        iface_group = QGroupBox("Wireless Interface Selection")
        iface_layout = QHBoxLayout()
        iface_group.setLayout(iface_layout)
        iface_layout.addWidget(QLabel("WiFi Interface:"))
        self.iface_combo = QComboBox()
        self.iface_combo.addItems(self.wireless_interfaces)
        iface_layout.addWidget(self.iface_combo)
        layout.addWidget(iface_group)

        # Command history
        history_group = QGroupBox("Command History")
        history_layout = QVBoxLayout()
        self.history_list = QListWidget()
        self.history_list.setMaximumHeight(100)
        history_layout.addWidget(self.history_list)
        history_btn_layout = QHBoxLayout()
        self.btn_clear_history = QPushButton("Clear History")
        self.btn_clear_history.clicked.connect(self.clear_history)
        history_btn_layout.addWidget(self.btn_clear_history)
        self.btn_save_history = QPushButton("Save History")
        self.btn_save_history.clicked.connect(self.save_history)
        history_btn_layout.addWidget(self.btn_save_history)
        history_layout.addLayout(history_btn_layout)
        history_group.setLayout(history_layout)
        layout.addWidget(history_group)

        # Commands list
        self.aircrack_tree = QTreeWidget()
        self.aircrack_tree.setHeaderHidden(True)
        layout.addWidget(self.aircrack_tree)

        # Command categories and tooltips
        commands = {
            "Monitor Mode": [
                ("airmon-ng start <iface>", "Enable monitor mode on the selected wireless interface."),
                ("airmon-ng stop <iface>", "Disable monitor mode on the selected wireless interface.")
            ],
            "Packet Capture": [
                ("airodump-ng <iface>", "Capture packets and display nearby WiFi networks and clients."),
                ("airodump-ng -w <file> <iface>", "Capture packets and save to a file for later analysis.")
            ],
            "Attacks": [
                ("aireplay-ng --deauth <count> -a <bssid> <iface>", "Send deauthentication packets to disconnect clients from an AP."),
                ("aireplay-ng --fakeauth ...", "Fake authentication with an AP (various options).")
            ],
            "Cracking": [
                ("aircrack-ng <capture.cap>", "Attempt to crack WPA/WPA2-PSK keys from a capture file.")
            ]
        }
        for cat_name, scans in commands.items():
            cat_item = QTreeWidgetItem([cat_name])
            cat_item.setToolTip(0, f"{cat_name}: {self.get_category_tooltip(cat_name)}")
            cat_item.setExpanded(True)
            self.aircrack_tree.addTopLevelItem(cat_item)
            for (cmd, tip) in scans:
                child_item = QTreeWidgetItem([cmd])
                child_item.setToolTip(0, tip)
                cat_item.addChild(child_item)

        # Buttons row
        btn_layout = QHBoxLayout()
        layout.addLayout(btn_layout)
        self.btn_run = QPushButton("Run Selected")
        self.btn_run.clicked.connect(self.run_selected)
        btn_layout.addWidget(self.btn_run)
        self.btn_stop = QPushButton("Stop Scan")
        self.btn_stop.clicked.connect(self.stop_scan)
        btn_layout.addWidget(self.btn_stop)

    def get_category_tooltip(self, cat_name):
        tooltips = {
            "Monitor Mode": "Enable or disable monitor mode on wireless interfaces.",
            "Packet Capture": "Capture WiFi packets and discover networks/clients.",
            "Attacks": "Perform wireless attacks such as deauthentication.",
            "Cracking": "Attempt to recover WiFi keys from captured packets."
        }
        return tooltips.get(cat_name, "")

    def run_selected(self):
        selected_item = self.aircrack_tree.currentItem()
        if not selected_item or not selected_item.parent():
            if self.parent_main:
                self.parent_main.log_aircrack("Please select a specific Aircrack-ng command.")
            return
        cmd_text = selected_item.text(0)
        iface = self.iface_combo.currentText()
        # Prompt for placeholders
        placeholders = re.findall(r'<(\w+)>', cmd_text)
        values = {}
        for ph in placeholders:
            if ph == 'iface':
                values[ph] = iface
            else:
                val, ok = QInputDialog.getText(self, f"Enter value for {ph}", f"Value for <{ph}>:")
                if not ok or not val:
                    if self.parent_main:
                        self.parent_main.log_aircrack(f"Command cancelled: missing value for <{ph}>")
                    return
                values[ph] = val
        # Replace all placeholders
        for ph, val in values.items():
            cmd_text = cmd_text.replace(f"<{ph}>", val)
        cmd_list = cmd_text.split()
        self.add_to_history(" ".join(cmd_list))
        if self.parent_main:
            self.parent_main.log_aircrack(f"[*] Running: {' '.join(cmd_list)}")
        # --- Add scan result to database ---
        if self.parent_main:
            self.current_scan_id = self.parent_main.add_scan_result(
                tool_name="aircrack-ng",
                target=iface,
                parameters=" ".join(cmd_list[1:])  # skip 'aircrack-ng' itself
            )
        # Show progress dialog
        self.progress_dialog = QProgressDialog("Running Aircrack-ng command...", "", 0, 0, self)
        self.progress_dialog.setWindowTitle("Aircrack-ng Scan")
        self.progress_dialog.setWindowModality(Qt.WindowModality.NonModal)
        self.progress_dialog.setCancelButtonText("")
        self.progress_dialog.show()
        try:
            self.process_thread = ExternalProcessThread(cmd_list)
            self.process_thread.output_signal.connect(self.on_aircrack_output)
            self.process_thread.finished_signal.connect(self.on_aircrack_finished)
            self.process_thread.error_signal.connect(self.handle_command_error)
            self.process_thread.start()
        except Exception as e:
            if self.parent_main:
                self.parent_main.log_aircrack(f"[ERROR] Failed to start Aircrack-ng command: {e}")
            if hasattr(self, 'progress_dialog'):
                self.progress_dialog.close()

    def on_aircrack_output(self, output):
        if self.parent_main:
            self.parent_main.log_aircrack(output)
        self.aircrack_output_buffer.append(output)
        # TODO: Parse output and update DB/device registry as needed

    def on_aircrack_finished(self, exit_code):
        if self.parent_main:
            self.parent_main.log_aircrack(f"[+] Aircrack-ng finished (exit code {exit_code}).\n")
        full_output = '\n'.join(self.aircrack_output_buffer)
        # --- Parse output for APs, clients, cracked keys ---
        aps, clients, cracked_keys = self.parse_aircrack_output(full_output)
        # Register APs and clients as devices
        ap_mac_to_essid = {}
        ap_mac_to_device_id = {}
        for ap in aps:
            ap_mac_to_essid[ap.get('bssid')] = ap.get('essid')
            device_id = None
            if self.parent_main:
                self.parent_main.register_device(
                    ip=None,
                    hostname=ap.get('essid'),
                    ports=None,
                    source='aircrack-ng',
                    services=None,
                    os_info=None,
                    mac_address=ap.get('bssid'),
                    vendor=None,
                    latency=None,
                    traceroute=None,
                    device_type='access_point',
                    http_info=None,
                    smb_info=None,
                    ssl_info=None,
                    snmp_info=None,
                    vulnerabilities=None
                )
                # Try to get device_id from DB
                if hasattr(self.parent_main, 'db'):
                    dev = self.parent_main.db.get_device(ap.get('bssid'))
                    if dev:
                        device_id = dev.get('id')
            ap_mac_to_device_id[ap.get('bssid')] = device_id
        for client in clients:
            if self.parent_main:
                self.parent_main.register_device(
                    ip=None,
                    hostname=None,
                    ports=None,
                    source='aircrack-ng',
                    services=None,
                    os_info=None,
                    mac_address=client.get('mac'),
                    vendor=None,
                    latency=None,
                    traceroute=None,
                    device_type='wifi_client',
                    http_info=None,
                    smb_info=None,
                    ssl_info=None,
                    snmp_info=None,
                    vulnerabilities=None
                )
        # Store cracked keys in wifi_keys table
        if self.parent_main and hasattr(self.parent_main, 'db'):
            for key in cracked_keys:
                for ap in aps:
                    wifi_key_info = {
                        'device_id': ap_mac_to_device_id.get(ap.get('bssid')),
                        'bssid': ap.get('bssid'),
                        'essid': ap.get('essid'),
                        'key': key.get('key'),
                        'cracked_at': None
                    }
                    try:
                        self.parent_main.db.add_wifi_key(wifi_key_info)
                        if self.parent_main:
                            self.parent_main.log_aircrack(f"[DB] Stored cracked key for {ap.get('essid')} ({ap.get('bssid')})")
                    except Exception as e:
                        if self.parent_main:
                            self.parent_main.log_aircrack(f"[DB ERROR] Failed to store cracked key: {e}")
        # Store cracked keys as vulnerabilities for the relevant AP
        for key in cracked_keys:
            vuln = {
                'name': 'wifi_key',
                'description': f"Cracked key: {key.get('key')}",
                'severity': 'high'
            }
            for ap in aps:
                if self.parent_main:
                    self.parent_main.register_device(
                        ip=None,
                        hostname=ap.get('essid'),
                        ports=None,
                        source='aircrack-ng',
                        services=None,
                        os_info=None,
                        mac_address=ap.get('bssid'),
                        vendor=None,
                        latency=None,
                        traceroute=None,
                        device_type='access_point',
                        http_info=None,
                        smb_info=None,
                        ssl_info=None,
                        snmp_info=None,
                        vulnerabilities=[vuln]
                    )
        # --- Update scan result in database ---
        if self.parent_main and hasattr(self, 'current_scan_id'):
            self.parent_main.update_scan_result(
                scan_id=self.current_scan_id,
                output=full_output,
                error=None if exit_code == 0 else f"Exit code: {exit_code}",
                status="finished" if exit_code == 0 else "error"
            )
            del self.current_scan_id
        self.aircrack_output_buffer = []
        self.process_thread = None
        if hasattr(self, 'progress_dialog'):
            self.progress_dialog.close()
            del self.progress_dialog

    def stop_scan(self):
        if self.process_thread:
            if self.parent_main:
                self.parent_main.log_aircrack("[*] Stopping Aircrack-ng command...")
            self.process_thread.stop()
            self.process_thread = None
        else:
            if self.parent_main:
                self.parent_main.log_aircrack("No Aircrack-ng command is running.")

    def is_tool_available(self, tool_name):
        return shutil.which(tool_name) is not None

    def add_to_history(self, cmd_str):
        self.history_list.insertItem(0, cmd_str)
        # TODO: Save to config if needed

    def clear_history(self):
        self.history_list.clear()

    def save_history(self):
        # TODO: Save command history to file
        pass

    def cleanup_threads(self):
        if hasattr(self, 'process_thread') and self.process_thread:
            self.process_thread.wait()
            self.process_thread = None

    def handle_command_error(self, error_msg: str):
        if self.parent_main:
            self.parent_main.log_aircrack(f"[ERROR] {error_msg}")

    def parse_aircrack_output(self, output):
        """
        Parse Aircrack-ng output for APs, clients, and cracked keys.
        Returns (aps, clients, cracked_keys) as lists of dicts.
        """
        aps = []
        clients = []
        cracked_keys = []
        # Example AP line: BSSID              PWR  Beacons    #Data, #/s  CH  MB   ENC  CIPHER AUTH ESSID
        ap_regex = re.compile(r'([0-9A-Fa-f:]{17})\s+\d+\s+\d+\s+\d+,?\s*\d*\s+(\d+)\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)')
        # Example client line: Station MAC, AP MAC, ...
        client_section = False
        for line in output.splitlines():
            if 'Station MAC' in line and 'AP MAC' in line:
                client_section = True
                continue
            if not client_section:
                ap_match = ap_regex.match(line)
                if ap_match:
                    aps.append({
                        'bssid': ap_match.group(1),
                        'channel': ap_match.group(2),
                        'encryption': ap_match.group(3),
                        'cipher': ap_match.group(4),
                        'auth': ap_match.group(5),
                        'essid': ap_match.group(6).strip()
                    })
            else:
                # Try to parse client lines: MAC, AP MAC, ...
                parts = line.strip().split()
                if len(parts) >= 2 and re.match(r'([0-9A-Fa-f:]{17})', parts[0]) and re.match(r'([0-9A-Fa-f:]{17})', parts[1]):
                    clients.append({'mac': parts[0], 'ap_mac': parts[1]})
            # Cracked key: KEY FOUND! [ <key> ]
            key_match = re.search(r'KEY FOUND! \[ (.+) \]', line)
            if key_match:
                cracked_keys.append({'key': key_match.group(1)})
        return aps, clients, cracked_keys 