from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QGroupBox, QDateEdit, QComboBox, QDialog, QCheckBox, QDialogButtonBox, QFormLayout
)
from PyQt6.QtCore import Qt, QDate
import csv
from datetime import datetime, timedelta

class DatabaseSearchPanel(QWidget):
    def __init__(self, db_manager, parent=None):
        super().__init__(parent)
        self.db = db_manager
        self.available_columns = self.get_all_columns()
        self.visible_columns = list(self.available_columns)  # Start with all columns visible
        self.search_fields = []  # List of (column_combo, value_input)
        self.init_ui()

    def get_all_columns(self):
        # For now, union of all device, port, vuln, wifi_keys columns
        columns = set([
            'ip_address', 'hostname', 'mac_address', 'vendor', 'os_info', 'latency', 'first_seen', 'last_seen', 'status', 'notes', 'device_type',
            'port_number', 'protocol', 'service', 'version', 'state',
            'vuln_name', 'severity', 'vuln_description', 'cve_id',
            'wifi_bssid', 'wifi_essid', 'wifi_key', 'wifi_cracked_at'
        ])
        return sorted(columns)

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)

        # --- Search Inputs ---
        input_group = QGroupBox("Search Filters")
        input_layout = QHBoxLayout()
        input_group.setLayout(input_layout)

        # Columns button
        self.columns_btn = QPushButton("Columns")
        self.columns_btn.clicked.connect(self.show_column_chooser)
        input_layout.addWidget(self.columns_btn)

        # Add/Remove search fields
        self.add_search_btn = QPushButton("Add Search Field")
        self.add_search_btn.clicked.connect(self.add_search_field)
        input_layout.addWidget(self.add_search_btn)
        self.remove_search_btn = QPushButton("Remove Search Field")
        self.remove_search_btn.clicked.connect(self.remove_search_field)
        input_layout.addWidget(self.remove_search_btn)

        # Show All button
        self.show_all_btn = QPushButton("Show All")
        self.show_all_btn.clicked.connect(self.show_all_records)
        input_layout.addWidget(self.show_all_btn)

        # Dynamic search fields area
        self.search_fields_layout = QHBoxLayout()
        input_layout.addLayout(self.search_fields_layout)
        self.add_search_field()  # Start with one field

        self.search_btn = QPushButton("Search")
        self.search_btn.clicked.connect(self.run_search)
        input_layout.addWidget(self.search_btn)

        self.export_btn = QPushButton("Export to CSV")
        self.export_btn.clicked.connect(self.export_results)
        input_layout.addWidget(self.export_btn)

        layout.addWidget(input_group)

        # --- Results Table ---
        self.results_table = QTableWidget(0, 1)
        self.results_table.setColumnCount(1)
        self.results_table.setHorizontalHeaderLabels(["Results will appear here"])
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.results_table)

        # --- Summary Stats ---
        self.summary_label = QLabel()
        layout.addWidget(self.summary_label)
        self.update_summary()

        self.current_results = []

    def show_column_chooser(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Select Columns")
        layout = QVBoxLayout(dialog)
        checkboxes = []
        for col in self.available_columns:
            cb = QCheckBox(col)
            cb.setChecked(col in self.visible_columns)
            layout.addWidget(cb)
            checkboxes.append(cb)
        btn_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        layout.addWidget(btn_box)
        btn_box.accepted.connect(dialog.accept)
        btn_box.rejected.connect(dialog.reject)
        if dialog.exec():
            self.visible_columns = [col for col, cb in zip(self.available_columns, checkboxes) if cb.isChecked()]
            self.update_table_columns()

    def add_search_field(self):
        col_combo = QComboBox()
        col_combo.addItems(self.available_columns)
        val_input = QLineEdit()
        self.search_fields_layout.addWidget(col_combo)
        self.search_fields_layout.addWidget(val_input)
        self.search_fields.append((col_combo, val_input))

    def remove_search_field(self):
        if self.search_fields:
            col_combo, val_input = self.search_fields.pop()
            self.search_fields_layout.removeWidget(col_combo)
            self.search_fields_layout.removeWidget(val_input)
            col_combo.deleteLater()
            val_input.deleteLater()

    def show_all_records(self):
        # Fetch all devices and join related info for visible columns
        try:
            devices = self.db.get_all_devices()
            enriched = []
            for dev in devices:
                row = {k: dev.get(k, '') for k in self.visible_columns}
                # Join ports
                if any(col in self.visible_columns for col in ['port_number', 'protocol', 'service', 'version', 'state']):
                    ports = self.db.get_device_ports(dev['id'])
                    if ports:
                        # Only show first port for now (could expand to multiple rows per device)
                        port = ports[0]
                        for k in ['port_number', 'protocol', 'service', 'version', 'state']:
                            if k in self.visible_columns:
                                row[k] = port.get(k, '')
                # Join vulnerabilities
                if any(col in self.visible_columns for col in ['vuln_name', 'severity', 'vuln_description', 'cve_id']):
                    vulns = self.db.get_device_vulnerabilities(dev['id'])
                    if vulns:
                        vuln = vulns[0]
                        if 'vuln_name' in self.visible_columns:
                            row['vuln_name'] = vuln.get('name', '')
                        if 'severity' in self.visible_columns:
                            row['severity'] = vuln.get('severity', '')
                        if 'vuln_description' in self.visible_columns:
                            row['vuln_description'] = vuln.get('description', '')
                        if 'cve_id' in self.visible_columns:
                            row['cve_id'] = vuln.get('cve_id', '')
                # Join wifi_keys
                if any(col in self.visible_columns for col in ['wifi_bssid', 'wifi_essid', 'wifi_key', 'wifi_cracked_at']):
                    wifi_keys = self.db.get_wifi_keys(dev['id'])
                    if wifi_keys:
                        key = wifi_keys[0]
                        if 'wifi_bssid' in self.visible_columns:
                            row['wifi_bssid'] = key.get('bssid', '')
                        if 'wifi_essid' in self.visible_columns:
                            row['wifi_essid'] = key.get('essid', '')
                        if 'wifi_key' in self.visible_columns:
                            row['wifi_key'] = key.get('key', '')
                        if 'wifi_cracked_at' in self.visible_columns:
                            row['wifi_cracked_at'] = key.get('cracked_at', '')
                enriched.append(row)
            self.set_results(enriched, "All Devices (joined info)")
        except Exception as e:
            QMessageBox.critical(self, "Show All Error", str(e))
            self.set_results([], "Error occurred")

    def update_table_columns(self):
        # Just re-run show_all_records for now
        self.show_all_records()

    def run_search(self):
        # Build filters from dynamic search fields
        filters = {}
        for col_combo, val_input in self.search_fields:
            col = col_combo.currentText()
            val = val_input.text().strip()
            if val:
                filters[col] = val
        try:
            devices = self.db.get_all_devices()
            enriched = []
            for dev in devices:
                row = {k: dev.get(k, '') for k in self.visible_columns}
                # Join ports
                if any(col in self.visible_columns or col in filters for col in ['port_number', 'protocol', 'service', 'version', 'state']):
                    ports = self.db.get_device_ports(dev['id'])
                    if ports:
                        port = ports[0]
                        for k in ['port_number', 'protocol', 'service', 'version', 'state']:
                            if k in self.visible_columns or k in filters:
                                row[k] = port.get(k, '')
                # Join vulnerabilities
                if any(col in self.visible_columns or col in filters for col in ['vuln_name', 'severity', 'vuln_description', 'cve_id']):
                    vulns = self.db.get_device_vulnerabilities(dev['id'])
                    if vulns:
                        vuln = vulns[0]
                        if 'vuln_name' in self.visible_columns or 'vuln_name' in filters:
                            row['vuln_name'] = vuln.get('name', '')
                        if 'severity' in self.visible_columns or 'severity' in filters:
                            row['severity'] = vuln.get('severity', '')
                        if 'vuln_description' in self.visible_columns or 'vuln_description' in filters:
                            row['vuln_description'] = vuln.get('description', '')
                        if 'cve_id' in self.visible_columns or 'cve_id' in filters:
                            row['cve_id'] = vuln.get('cve_id', '')
                # Join wifi_keys
                if any(col in self.visible_columns or col in filters for col in ['wifi_bssid', 'wifi_essid', 'wifi_key', 'wifi_cracked_at']):
                    wifi_keys = self.db.get_wifi_keys(dev['id'])
                    if wifi_keys:
                        key = wifi_keys[0]
                        if 'wifi_bssid' in self.visible_columns or 'wifi_bssid' in filters:
                            row['wifi_bssid'] = key.get('bssid', '')
                        if 'wifi_essid' in self.visible_columns or 'wifi_essid' in filters:
                            row['wifi_essid'] = key.get('essid', '')
                        if 'wifi_key' in self.visible_columns or 'wifi_key' in filters:
                            row['wifi_key'] = key.get('key', '')
                        if 'wifi_cracked_at' in self.visible_columns or 'wifi_cracked_at' in filters:
                            row['wifi_cracked_at'] = key.get('cracked_at', '')
                # Apply filters
                match = True
                for k, v in filters.items():
                    if str(row.get(k, '')).lower() != v.lower():
                        match = False
                        break
                if match:
                    enriched.append(row)
            self.set_results(enriched, f"Filtered search: {filters}")
        except Exception as e:
            QMessageBox.critical(self, "Search Error", str(e))
            self.set_results([], "Error occurred")

    def set_results(self, results, label):
        self.current_results = results
        if not results:
            self.results_table.setColumnCount(1)
            self.results_table.setRowCount(0)
            self.results_table.setHorizontalHeaderLabels(["No results"])
            self.summary_label.setText(f"{label}: 0 results")
            return
        headers = list(results[0].keys())
        self.results_table.setColumnCount(len(headers))
        self.results_table.setRowCount(len(results))
        self.results_table.setHorizontalHeaderLabels(headers)
        for row_idx, row in enumerate(results):
            for col_idx, key in enumerate(headers):
                val = row[key]
                self.results_table.setItem(row_idx, col_idx, QTableWidgetItem(str(val)))
        self.summary_label.setText(f"{label}: {len(results)} results")
        self.results_table.resizeColumnsToContents()

    def export_results(self):
        if not self.current_results:
            QMessageBox.information(self, "Export", "No results to export.")
            return
        filename = f"swisscyberknife_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        try:
            with open(filename, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=self.current_results[0].keys())
                writer.writeheader()
                writer.writerows(self.current_results)
            QMessageBox.information(self, "Export", f"Results exported to {filename}")
        except Exception as e:
            QMessageBox.critical(self, "Export Error", str(e))

    def update_summary(self):
        summary = self.db.generate_network_summary()
        if not summary:
            self.summary_label.setText("No summary available.")
            return
        text = f"<b>Total Devices:</b> {summary.get('total_devices', 0)}<br>"
        text += "<b>Top Ports:</b> " + ', '.join(f"{p['port']}/{p['protocol']} ({p['count']})" for p in summary.get('top_ports', [])) + "<br>"
        text += "<b>Top Services:</b> " + ', '.join(f"{s['service']} ({s['count']})" for s in summary.get('top_services', [])) + "<br>"
        text += f"<b>Total Vulnerabilities:</b> {summary.get('total_vulnerabilities', 0)}"
        self.summary_label.setText(text) 