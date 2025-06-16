import time
import sys
import os
import importlib.util
import glob
import re

try:
    from PyQt6.QtWidgets import (
        QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QListWidget, QListWidgetItem, QTabWidget, QPlainTextEdit,
        QLineEdit, QLabel, QComboBox, QMessageBox, QSplitter, QPushButton,
        QMenuBar, QMenu, QFileDialog
    )
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QAction
except ImportError as e:
    print(f"Error importing PyQt6: {e}")
    print("Please install PyQt6: pip install PyQt6==6.4.2")
    sys.exit(1)

try:
    from bettercap_panel import BettercapPanel
    from nmap_panel import NmapPanel
    from ettercap_panel import EttercapPanel
    from responder_panel import ResponderPanel
    from driftnet_panel import DriftnetPanel
    from network_devices_panel import NetworkDevicesPanel
    from database_manager import DatabaseManager
    from privilege_manager import PrivilegeManager
    from database_search_panel import DatabaseSearchPanel
    from aircrack_panel import AircrackPanel
except ImportError as e:
    print(f"Error importing panels: {e}")
    print("Please ensure all panel files are in the same directory")
    sys.exit(1)

import subprocess

def check_interfaces_up():
    try:
        result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
        up_interfaces = []
        for line in result.stdout.split('\n'):
            if 'state UP' in line:
                iface = line.split(':')[1].strip().split('@')[0]
                if iface != 'lo':
                    up_interfaces.append(iface)
        return up_interfaces
    except Exception:
        return []

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db_path = None  # Store the current database path
        self.db = DatabaseManager()
        self.db_path = self.db.db_path  # Initial path
        self.setWindowTitle(f"Swiss Cyber Knife - DB: {self.db_path}")
        self.resize(1200, 600)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # Add menu bar
        self.menu_bar = QMenuBar(self)
        self.setMenuBar(self.menu_bar)
        file_menu = QMenu("File", self)
        self.menu_bar.addMenu(file_menu)
        select_db_action = QAction("Select Database Location...", self)
        select_db_action.triggered.connect(self.select_database_location)
        file_menu.addAction(select_db_action)

        #
        # GLOBAL OPTIONS (Target, Ports, Interface)
        #
        global_options_layout = QHBoxLayout()
        main_layout.addLayout(global_options_layout)

        lbl_target = QLabel("Target(s):")
        global_options_layout.addWidget(lbl_target)

        self.global_target_input = QLineEdit()
        self.global_target_input.setPlaceholderText("e.g. 192.168.1.0/24 or Hostname")
        global_options_layout.addWidget(self.global_target_input)

        lbl_ports = QLabel("Ports:")
        global_options_layout.addWidget(lbl_ports)

        self.global_ports_input = QLineEdit()
        self.global_ports_input.setPlaceholderText("Optional ports, e.g. 80,443")
        global_options_layout.addWidget(self.global_ports_input)

        lbl_iface = QLabel("Interface:")
        global_options_layout.addWidget(lbl_iface)

        self.global_iface_combo = QComboBox()
        self.global_iface_combo.addItems(["eth0", "wlan0", "any"])
        global_options_layout.addWidget(self.global_iface_combo)

        # Add Refresh Interfaces button
        self.btn_refresh_ifaces = QPushButton("Refresh Interfaces")
        self.btn_refresh_ifaces.clicked.connect(self.refresh_interfaces)
        global_options_layout.addWidget(self.btn_refresh_ifaces)

        #
        # SPLITTER: top area vs bottom logs
        #
        self.vertical_splitter = QSplitter(Qt.Orientation.Vertical)
        main_layout.addWidget(self.vertical_splitter, stretch=1)

        #
        # TOP SPLITTER: side nav + stacked widget
        #
        self.top_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.top_splitter.setChildrenCollapsible(False)

        self.nav_list = QListWidget()
        self.top_splitter.addWidget(self.nav_list)

        from PyQt6.QtWidgets import QStackedWidget
        self.stack = QStackedWidget()
        self.top_splitter.addWidget(self.stack)

        # Add the network devices panel to the right
        self.network_devices_panel = NetworkDevicesPanel(parent_main=self)
        self.top_splitter.addWidget(self.network_devices_panel)
        self.top_splitter.setStretchFactor(0, 1)
        self.top_splitter.setStretchFactor(1, 3)
        self.top_splitter.setStretchFactor(2, 2)

        self.vertical_splitter.addWidget(self.top_splitter)

        #
        # BOTTOM TABBED LOGS
        #
        self.tabbed_logs_container = QWidget()
        logs_layout = QVBoxLayout(self.tabbed_logs_container)
        self.tabbed_logs_container.setLayout(logs_layout)

        self.log_tabs = QTabWidget()
        logs_layout.addWidget(self.log_tabs)

        self.tab_bettercap = QPlainTextEdit()
        self.tab_bettercap.setReadOnly(True)
        self.tab_bettercap.setPlaceholderText("Bettercap Output...")
        self.log_tabs.addTab(self.tab_bettercap, "Bettercap")

        self.tab_nmap = QPlainTextEdit()
        self.tab_nmap.setReadOnly(True)
        self.tab_nmap.setPlaceholderText("Nmap Output...")
        self.log_tabs.addTab(self.tab_nmap, "Nmap")

        self.tab_ettercap = QPlainTextEdit()
        self.tab_ettercap.setReadOnly(True)
        self.tab_ettercap.setPlaceholderText("Ettercap Output...")
        self.log_tabs.addTab(self.tab_ettercap, "Ettercap")

        self.tab_responder = QPlainTextEdit()
        self.tab_responder.setReadOnly(True)
        self.tab_responder.setPlaceholderText("Responder Output...")
        self.log_tabs.addTab(self.tab_responder, "Responder")

        # Driftnet tab
        self.tab_driftnet = QPlainTextEdit()
        self.tab_driftnet.setReadOnly(True)
        self.tab_driftnet.setPlaceholderText("Driftnet Output...")
        self.log_tabs.addTab(self.tab_driftnet, "Driftnet")

        # Aircrack-ng tab
        self.tab_aircrack = QPlainTextEdit()
        self.tab_aircrack.setReadOnly(True)
        self.tab_aircrack.setPlaceholderText("Aircrack-ng Output...")
        self.log_tabs.addTab(self.tab_aircrack, "Aircrack-ng")

        # --- Database Search Tab ---
        self.database_search_panel = DatabaseSearchPanel(self.db, parent=self)
        self.log_tabs.addTab(self.database_search_panel, "Database Search")

        self.vertical_splitter.addWidget(self.tabbed_logs_container)

        # Optionally adjust the split ratio
        self.vertical_splitter.setStretchFactor(0, 4)
        self.vertical_splitter.setStretchFactor(1, 2)

        self.MAX_LOG_LINES = 1000

        #
        # Create Panels
        #
        self.bettercap_panel = BettercapPanel(parent_main=self)
        self.nmap_panel = NmapPanel(parent_main=self)   # QTree categories
        self.ettercap_panel = EttercapPanel(parent_main=self)
        self.responder_panel = ResponderPanel(parent_main=self)
        self.driftnet_panel = DriftnetPanel(parent_main=self)
        self.aircrack_panel = AircrackPanel(parent_main=self)

        # Add them in the order for the nav_list
        self.stack.addWidget(self.bettercap_panel)   # index 0
        self.stack.addWidget(self.nmap_panel)        # index 1
        self.stack.addWidget(self.ettercap_panel)    # index 2
        self.stack.addWidget(self.responder_panel)   # index 3
        self.stack.addWidget(self.driftnet_panel)    # index 4
        self.stack.addWidget(self.aircrack_panel)    # index 5

        nav_items = ["Bettercap", "Nmap", "Ettercap", "Responder", "Driftnet"]
        nav_items.append("Aircrack-ng")
        for i, label in enumerate(nav_items):
            item = QListWidgetItem(label)
            self.nav_list.addItem(item)

        self.nav_list.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav_list.setCurrentRow(0)

        self.device_registry = {}  # key: ip, value: dict with details

        #
        # Privilege Manager
        #
        user = os.environ.get('SCYBERKNIFE_DROPUSER', 'nobody')
        # group = os.environ.get('SCYBERKNIFE_DROPGROUP', 'nogroup')
        if not PrivilegeManager.drop_privileges(user):
            QMessageBox.warning(self, "Privilege Warning", f"Failed to drop privileges to {user}. The application will continue running as root.")

        # Warn if no interfaces are up
        up_ifaces = check_interfaces_up()
        if not up_ifaces:
            QMessageBox.warning(self, "No Network Interfaces Up", "No network interfaces are up. Please bring up an interface (e.g., eth0 or wlan0) before using network tools.")

        # After creating built-in panels, load plugins
        self.plugin_panels = []
        self.load_plugins()
        for plugin in self.plugin_panels:
            self.stack.addWidget(plugin)
            item = QListWidgetItem(getattr(plugin, 'plugin_name', plugin.__class__.__name__))
            self.nav_list.addItem(item)

    def load_plugins(self):
        plugin_dir = os.path.join(os.path.dirname(__file__), 'plugins')
        plugin_files = glob.glob(os.path.join(plugin_dir, '*.py'))
        for file_path in plugin_files:
            if file_path.endswith('__init__.py') or file_path.endswith('base_plugin_panel.py'):
                continue
            module_name = os.path.splitext(os.path.basename(file_path))[0]
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                try:
                    spec.loader.exec_module(module)
                    for attr in dir(module):
                        obj = getattr(module, attr)
                        # Only add classes that inherit from BasePluginPanel
                        try:
                            from plugins.base_plugin_panel import BasePluginPanel
                            if isinstance(obj, type) and issubclass(obj, BasePluginPanel) and obj is not BasePluginPanel:
                                plugin_instance = obj(parent_main=self)
                                self.plugin_panels.append(plugin_instance)
                        except Exception:
                            continue
                except Exception as e:
                    print(f"[PLUGIN LOAD ERROR] {file_path}: {e}")

    #
    # Logging
    #
    def log_bettercap(self, message: str):
        if self.tab_bettercap.blockCount() > self.MAX_LOG_LINES:
            self.tab_bettercap.clear()
            self.tab_bettercap.appendPlainText("...[older logs truncated]...\n")
        self.tab_bettercap.appendPlainText(message)

    def log_nmap(self, message: str):
        if self.tab_nmap.blockCount() > self.MAX_LOG_LINES:
            self.tab_nmap.clear()
            self.tab_nmap.appendPlainText("...[older logs truncated]...\n")
        self.tab_nmap.appendPlainText(message)

    def log_ettercap(self, message: str):
        if self.tab_ettercap.blockCount() > self.MAX_LOG_LINES:
            self.tab_ettercap.clear()
            self.tab_ettercap.appendPlainText("...[older logs truncated]...\n")
        self.tab_ettercap.appendPlainText(message)

    def log_responder(self, message: str):
        if self.tab_responder.blockCount() > self.MAX_LOG_LINES:
            self.tab_responder.clear()
            self.tab_responder.appendPlainText("...[older logs truncated]...\n")
        self.tab_responder.appendPlainText(message)

    def log_driftnet(self, message: str):
        if self.tab_driftnet.blockCount() > self.MAX_LOG_LINES:
            self.tab_driftnet.clear()
            self.tab_driftnet.appendPlainText("...[older logs truncated]...\n")
        self.tab_driftnet.appendPlainText(message)

    def log_aircrack(self, message: str):
        if self.tab_aircrack.blockCount() > self.MAX_LOG_LINES:
            self.tab_aircrack.clear()
            self.tab_aircrack.appendPlainText("...[older logs truncated]...\n")
        self.tab_aircrack.appendPlainText(message)

    #
    # Global Accessors
    #
    def get_global_target(self) -> str:
        return self.global_target_input.text().strip()

    def get_global_ports(self) -> str:
        return self.global_ports_input.text().strip()

    def get_global_interface(self) -> str:
        return self.global_iface_combo.currentText()

    #
    # closeEvent for graceful thread stop
    #
    def closeEvent(self, a0):
        if a0 is None:
            return

        # Clean up all panel threads
        if hasattr(self.bettercap_panel, 'cleanup_threads'):
            self.bettercap_panel.cleanup_threads()
        if hasattr(self.nmap_panel, 'cleanup_threads'):
            self.nmap_panel.cleanup_threads()
        if hasattr(self.ettercap_panel, 'cleanup_threads'):
            self.ettercap_panel.cleanup_threads()
        if hasattr(self.responder_panel, 'cleanup_threads'):
            self.responder_panel.cleanup_threads()
        if hasattr(self.driftnet_panel, 'cleanup_threads'):
            self.driftnet_panel.cleanup_threads()
        if hasattr(self.network_devices_panel, 'cleanup_threads'):
            self.network_devices_panel.cleanup_threads()
        if hasattr(self, 'aircrack_panel') and hasattr(self.aircrack_panel, 'cleanup_threads'):
            self.aircrack_panel.cleanup_threads()

        super().closeEvent(a0)

    def register_device(self, ip, hostname=None, ports=None, source=None, services=None, 
                       os_info=None, mac_address=None, vendor=None, latency=None, traceroute=None,
                       device_type=None, http_info=None, smb_info=None, ssl_info=None, snmp_info=None, vulnerabilities=None):
        """Enhanced device registration with more information"""
        print(f"[DEBUG][MainWindow] register_device called: ip={ip}, hostname={hostname}, ports={ports}, "
              f"source={source}, services={services}, os_info={os_info}, mac_address={mac_address}, "
              f"vendor={vendor}, latency={latency}, traceroute={traceroute}, device_type={device_type}, "
              f"http_info={http_info}, smb_info={smb_info}, ssl_info={ssl_info}, snmp_info={snmp_info}, vulnerabilities={vulnerabilities}")
        
        # Update in-memory registry
        if ip not in self.device_registry:
            print(f"[DEBUG][MainWindow] Adding new device to registry: {ip}")
            self.device_registry[ip] = {
                'hostname': hostname or ip,
                'ports': set(ports) if ports else set(),
                'sources': set([source]) if source else set(),
                'os_info': os_info,
                'mac_address': mac_address,
                'vendor': vendor,
                'latency': latency,
                'traceroute': traceroute
            }
        else:
            print(f"[DEBUG][MainWindow] Updating existing device in registry: {ip}")
            if hostname:
                self.device_registry[ip]['hostname'] = hostname
            if ports:
                self.device_registry[ip]['ports'].update(ports)
            if source:
                self.device_registry[ip]['sources'].add(source)
            if os_info:
                self.device_registry[ip]['os_info'] = os_info
            if mac_address:
                self.device_registry[ip]['mac_address'] = mac_address
            if vendor:
                self.device_registry[ip]['vendor'] = vendor
            if latency:
                self.device_registry[ip]['latency'] = latency
            if traceroute:
                self.device_registry[ip]['traceroute'] = traceroute
        
        # Write to database
        try:
            device_info = {
                'ip_address': ip,
                'hostname': hostname or ip,
                'os_info': os_info,
                'mac_address': mac_address,
                'vendor': vendor,
                'latency': latency,
                'status': 'active',
                'notes': None,
                'device_type': device_type
            }
            print(f"[DEBUG][MainWindow] Adding device to database: {device_info}")
            device_id = self.db.add_device(device_info)
            print(f"[DEBUG][MainWindow] Device added with ID: {device_id}")
            port_ids = []
            # Add ports and services
            if ports:
                for port in ports:
                    # Try to parse port string like "80/tcp (http)"
                    port_match = re.match(r'(\d+)/(tcp|udp) ?(?:\\(([^)]+)\\))?', str(port))
                    if port_match:
                        port_number = int(port_match.group(1))
                        protocol = port_match.group(2)
                        service = port_match.group(3) if port_match.group(3) else None
                    else:
                        # fallback: just port number
                        try:
                            port_number = int(str(port).split('/')[0])
                        except Exception:
                            continue
                        protocol = str(port).split('/')[1] if '/' in str(port) else 'tcp'
                        service = None
                    port_info = {
                        'port_number': port_number,
                        'protocol': protocol,
                        'service': service,
                        'state': 'open'
                    }
                    print(f"[DEBUG][MainWindow] Adding port to DB: {port_info}")
                    port_id = self.db.add_port(device_id, port_info)
                    port_ids.append(port_id)
                    # Add service if available
                    if service:
                        service_info = {
                            'name': service,
                            'state': 'open'
                        }
                        print(f"[DEBUG][MainWindow] Adding service to DB: {service_info}")
                        self.db.add_service(device_id, port_id, service_info)
            # Add traceroute if available
            if traceroute:
                for hop_num, hop_ip in enumerate(traceroute, 1):
                    traceroute_info = {
                        'hop_number': hop_num,
                        'ip_address': hop_ip,
                        'rtt': None  # Could be added if available
                    }
                    print(f"[DEBUG][MainWindow] Adding traceroute to DB: {traceroute_info}")
                    self.db.add_traceroute(device_id, traceroute_info)
            # Add HTTP info if present
            if http_info:
                print(f"[DEBUG][MainWindow] Adding HTTP info to DB: {http_info}")
                # Try to associate with first port if possible
                port_id = port_ids[0] if port_ids else None
                self.db.add_http_info(device_id, port_id, http_info)
            # Add SMB info if present
            if smb_info:
                print(f"[DEBUG][MainWindow] Adding SMB info to DB: {smb_info}")
                self.db.add_smb_info(device_id, smb_info)
            # Add SSL info if present
            if ssl_info:
                print(f"[DEBUG][MainWindow] Adding SSL info to DB: {ssl_info}")
                port_id = port_ids[0] if port_ids else None
                self.db.add_ssl_info(device_id, port_id, ssl_info)
            # Add SNMP info if present
            if snmp_info:
                print(f"[DEBUG][MainWindow] Adding SNMP info to DB: {snmp_info}")
                self.db.add_snmp_info(device_id, snmp_info)
            # Add vulnerabilities if present
            if vulnerabilities:
                for vuln in vulnerabilities:
                    vuln_info = {
                        'device_id': device_id,
                        'name': vuln.get('name'),
                        'description': vuln.get('description'),
                        'severity': vuln.get('severity', 'info')
                    }
                    print(f"[DEBUG][MainWindow] Adding vulnerability to DB: {vuln_info}")
                    try:
                        self.db.add_vulnerability(vuln_info)
                    except Exception as e:
                        print(f"[DB ERROR] Failed to add vulnerability: {e}")
            
        except Exception as e:
            print(f"[DB ERROR] {e}")
        
        # Notify the device panel to update
        if hasattr(self, 'network_devices_panel'):
            self.network_devices_panel.refresh_from_database()

    def add_scan_result(self, tool_name, target, parameters):
        self.db.add_scan_result(tool_name, target, parameters)

    def update_scan_result(self, scan_id, output, error, status):
        self.db.update_scan_result(scan_id, output=output, error=error, status=status)

    def refresh_interfaces(self):
        up_ifaces = check_interfaces_up()
        if not up_ifaces:
            QMessageBox.warning(self, "No Network Interfaces Up", "No network interfaces are up. Please bring up an interface (e.g., eth0 or wlan0) before using network tools.")
            # Disable all panels that require an interface
            self.bettercap_panel.setDisabled(True)
            self.nmap_panel.setDisabled(True)
            self.ettercap_panel.setDisabled(True)
            self.responder_panel.setDisabled(True)
            self.driftnet_panel.setDisabled(True)
        else:
            # Re-enable panels
            self.bettercap_panel.setDisabled(False)
            self.nmap_panel.setDisabled(False)
            self.ettercap_panel.setDisabled(False)
            self.responder_panel.setDisabled(False)
            self.driftnet_panel.setDisabled(False)
            # Optionally, trigger interface re-detection in panels
            if hasattr(self.bettercap_panel, 'detect_interfaces'):
                self.bettercap_panel.detect_interfaces()
            if hasattr(self.nmap_panel, 'refresh_interfaces'):
                self.nmap_panel.refresh_interfaces()
            # Update global interface combo
            self.global_iface_combo.clear()
            self.global_iface_combo.addItems(up_ifaces)

    def parse_nmap_output(self, output: str):
        print(f"[DEBUG][NmapPanel] RAW OUTPUT:\n{output}")
        print(f"[DEBUG][NmapPanel] Starting to parse Nmap output")
        # ... rest of code ...

    def select_database_location(self):
        db_path, _ = QFileDialog.getSaveFileName(self, "Select Database File", "", "SQLite Database (*.sqlite)")
        if db_path:
            print(f"[INFO] Selected new database path: {db_path}")
            self.db = DatabaseManager(db_path)
            self.db_path = db_path
            self.setWindowTitle(f"Swiss Cyber Knife - DB: {self.db_path}")
            # Update panels that use the database
            if hasattr(self, 'database_search_panel'):
                self.database_search_panel.db = self.db
                self.database_search_panel.update_summary()
            if hasattr(self, 'network_devices_panel'):
                self.network_devices_panel.parent_main = self  # Ensure panel can access new db via self
                if hasattr(self.network_devices_panel, 'update_from_registry'):
                    self.network_devices_panel.update_from_registry({})  # Optionally clear or reload
            # Optionally, refresh other panels as needed
