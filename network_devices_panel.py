from PyQt6.QtWidgets import QWidget, QVBoxLayout, QTableWidget, QTableWidgetItem, QLabel, QMessageBox
from PyQt6.QtCore import Qt, QThread, pyqtSignal
import nmap
import socket
import shutil

class NmapScanThread(QThread):
    scan_result_signal = pyqtSignal(list)

    def __init__(self, target_subnet):
        super().__init__()
        self.target_subnet = target_subnet

    def run(self):
        nm = nmap.PortScanner()
        try:
            nm.scan(hosts=self.target_subnet, arguments='-T4 -F --open')
            results = []
            for host in nm.all_hosts():
                ip = host
                try:
                    hostname = nm[host].hostname() or socket.gethostbyaddr(host)[0]
                except Exception:
                    hostname = ip
                ports = []
                for proto in nm[host].all_protocols():
                    lport = nm[host][proto].keys()
                    for port in lport:
                        state = nm[host][proto][port]['state']
                        if state == 'open':
                            ports.append(str(port))
                # Placeholder for vulnerabilities (could use nmap scripts in future)
                vulns = "-"
                results.append((ip, hostname, ', '.join(ports), vulns))
            self.scan_result_signal.emit(results)
        except Exception as e:
            self.scan_result_signal.emit([('Error', str(e), '', '')])

class NetworkDevicesPanel(QWidget):
    def __init__(self, parent_main=None):
        super().__init__()
        self.parent_main = parent_main
        if not shutil.which('nmap'):
            self.init_ui()
            self.setDisabled(True)
            QMessageBox.critical(self, "Nmap Not Found", "The 'nmap' binary is not installed or not in your PATH. Please install Nmap to use this panel.")
            return
        self.init_ui()
        self.start_scan()

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)
        self.label = QLabel("Discovered Devices:")
        layout.addWidget(self.label)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["IP Address", "Hostname", "Open Ports", "Vulnerabilities"])
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)

    def start_scan(self):
        # Use the global target if available, else default to local subnet
        target = "192.168.1.0/24"
        if self.parent_main and hasattr(self.parent_main, 'get_global_target'):
            t = self.parent_main.get_global_target()
            if t:
                target = t
        self.scan_thread = NmapScanThread(target)
        self.scan_thread.scan_result_signal.connect(self.populate_table)
        self.scan_thread.start()

    def populate_table(self, results):
        self.table.setRowCount(0)
        for row, (ip, hostname, ports, vulns) in enumerate(results):
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(ip))
            self.table.setItem(row, 1, QTableWidgetItem(hostname))
            self.table.setItem(row, 2, QTableWidgetItem(ports))
            self.table.setItem(row, 3, QTableWidgetItem(vulns))
            # Register device in main window/device registry/database
            if self.parent_main and hasattr(self.parent_main, 'register_device'):
                # Parse ports as a list of port numbers (if possible)
                port_list = []
                for p in ports.split(','):
                    p = p.strip()
                    if p:
                        try:
                            port_list.append(f"{int(p)}/tcp")
                        except Exception:
                            port_list.append(p)
                self.parent_main.register_device(
                    ip=ip,
                    hostname=hostname,
                    ports=port_list,
                    source='network_devices_panel',
                    services=None
                )

    def update_from_registry(self, registry: dict):
        """
        Optional: Refresh the table using updated registry data.
        """
        print(f"[DEBUG][NetworkDevicesPanel] Updating from registry with {len(registry)} devices")
        self.table.setRowCount(0)
        for ip, data in registry.items():
            print(f"[DEBUG][NetworkDevicesPanel] Processing device: {ip}")
            print(f"[DEBUG][NetworkDevicesPanel] - Data: {data}")
            hostname = data.get('hostname', ip)
            ports = ', '.join(str(p) for p in data.get('ports', []))
            vulns = 'From Registry'  # Placeholder for future vulnerability data
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(ip))
            self.table.setItem(row, 1, QTableWidgetItem(hostname))
            self.table.setItem(row, 2, QTableWidgetItem(ports))
            self.table.setItem(row, 3, QTableWidgetItem(vulns))

    def cleanup_threads(self):
        if hasattr(self, 'scan_thread') and self.scan_thread:
            self.scan_thread.wait()
            self.scan_thread = None

    def refresh_from_database(self):
        if not self.parent_main or not hasattr(self.parent_main, 'db'):
            return
        db = self.parent_main.db
        devices = db.get_all_devices()
        self.table.setRowCount(0)
        for row, device in enumerate(devices):
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(device.get('ip_address', '')))
            self.table.setItem(row, 1, QTableWidgetItem(device.get('hostname', '')))
            # Fetch open ports for this device
            ports = []
            if 'id' in device:
                try:
                    ports_data = db.get_device_ports(device['id'])
                    ports = [f"{p['port_number']}/{p['protocol']}" for p in ports_data if p.get('state') == 'open']
                except Exception:
                    ports = []
            self.table.setItem(row, 2, QTableWidgetItem(', '.join(ports)))
            # Placeholder for vulnerabilities
            self.table.setItem(row, 3, QTableWidgetItem('-'))
