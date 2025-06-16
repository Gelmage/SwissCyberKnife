from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QListWidget, QPushButton, QHBoxLayout,
    QListWidgetItem, QLabel, QComboBox, QGroupBox, QVBoxLayout,
    QMessageBox, QProgressDialog
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
import subprocess
import re
import os
import json
import logging
from datetime import datetime
from typing import List
from security_validator import SecurityValidator, SecurityException
import shutil

from external_process_thread import ExternalProcessThread

class InterfaceValidator(QThread):
    validation_complete = pyqtSignal(dict)
    
    def __init__(self, interface: str):
        super().__init__()
        self.interface = interface
        
    def run(self):
        result = {
            'exists': False,
            'wireless': False,
            'monitor_capable': False,
            'error': None
        }
        
        try:
            # Check if interface exists
            if not os.path.exists(f"/sys/class/net/{self.interface}"):
                result['error'] = f"Interface {self.interface} does not exist"
                self.validation_complete.emit(result)
                return
                
            result['exists'] = True
            
            # Check if wireless
            wireless_path = f"/sys/class/net/{self.interface}/wireless"
            result['wireless'] = os.path.exists(wireless_path)
            
            # Check monitor mode capability
            if result['wireless']:
                try:
                    iw_output = subprocess.run(['iw', 'phy'], capture_output=True, text=True)
                    if 'monitor' in iw_output.stdout:
                        result['monitor_capable'] = True
                except Exception as e:
                    result['error'] = f"Failed to check monitor mode: {str(e)}"
                    
        except Exception as e:
            result['error'] = str(e)
            
        self.validation_complete.emit(result)

class BettercapPanel(QWidget):
    """
    SMART Bettercap command launcher for v2.41.0.
    Auto-detects interfaces and only includes verified working commands.
    """
    def __init__(self, parent_main):
        super().__init__()
        self.parent_main = parent_main
        self.running_commands = {}
        self.ethernet_interfaces = []
        self.wireless_interfaces = []
        self.interface_capabilities = {}
        self.config_file = os.path.expanduser("~/.config/swisscyberknife/bettercap.json")
        self.setup_logging()
        self.load_config()
        self.interface_threads = []
        # Check for bettercap binary
        if not self.is_tool_available('bettercap'):
            self.init_ui()
            self.setDisabled(True)
            self.show_error("Bettercap Not Found", "The 'bettercap' binary is not installed or not in your PATH. Please install Bettercap to use this panel.")
            return
        self.detect_interfaces()
        self.init_ui()
        QTimer.singleShot(0, self.start_bettercap_checks)

    def setup_logging(self):
        """Setup logging configuration"""
        self.logger = logging.getLogger('BettercapPanel')
        self.logger.setLevel(logging.DEBUG)
        
        # Create logs directory if it doesn't exist
        log_dir = os.path.expanduser("~/.config/swisscyberknife/logs")
        os.makedirs(log_dir, exist_ok=True)
        
        # File handler
        log_file = os.path.join(log_dir, f"bettercap_{datetime.now().strftime('%Y%m%d')}.log")
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.DEBUG)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        
        # Formatter
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
        
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)

    def load_config(self):
        """Load configuration from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    self.config = json.load(f)
            else:
                self.config = {
                    'version': '2.41.0',
                    'max_concurrent_commands': 3,
                    'command_timeout': 300,  # 5 minutes
                    'log_retention_days': 7,
                    'saved_commands': [],
                    'command_history': []
                }
                self.save_config()
        except Exception as e:
            self.logger.error(f"Failed to load config: {e}")
            self.config = {
                'version': '2.41.0',
                'max_concurrent_commands': 3,
                'command_timeout': 300,
                'log_retention_days': 7,
                'saved_commands': [],
                'command_history': []
            }

    def save_config(self):
        """Save configuration to file"""
        try:
            os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=4)
        except Exception as e:
            self.logger.error(f"Failed to save config: {e}")

    def detect_interfaces(self):
        """Detect available network interfaces with validation"""
        try:
            # Get all network interfaces
            result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
            interfaces = []
            
            for line in result.stdout.split('\n'):
                match = re.search(r'^\d+:\s+([^:@]+)', line)
                if match:
                    iface = match.group(1).strip()
                    if iface != 'lo':  # Skip loopback
                        interfaces.append(iface)
            
            # Validate each interface
            for iface in interfaces:
                validator = InterfaceValidator(iface)
                validator.validation_complete.connect(
                    lambda result, i=iface: self.on_interface_validated(result, i)
                )
                self.interface_threads.append(validator)
                validator.start()
                
        except Exception as e:
            self.logger.error(f"Interface detection failed: {e}")
            self.show_error("Interface Detection Error", 
                          "Failed to detect network interfaces. Please check your system configuration.")
            
    def on_interface_validated(self, result: dict, interface: str):
        """Handle interface validation results"""
        if result['error']:
            self.logger.warning(f"Interface {interface} validation error: {result['error']}")
            return
            
        if result['wireless']:
            self.wireless_interfaces.append(interface)
            self.interface_capabilities[interface] = {
                'monitor_capable': result['monitor_capable']
            }
        else:
            self.ethernet_interfaces.append(interface)
            
        # Update UI if it exists
        if hasattr(self, 'wifi_combo'):
            self.update_interface_combos()

    def update_interface_combos(self):
        """Update interface combo boxes with validated interfaces"""
        current_eth = self.eth_combo.currentText()
        current_wifi = self.wifi_combo.currentText()
        
        self.eth_combo.clear()
        self.wifi_combo.clear()
        
        self.eth_combo.addItems(self.ethernet_interfaces)
        self.wifi_combo.addItems(self.wireless_interfaces)
        
        # Try to restore previous selections
        if current_eth in self.ethernet_interfaces:
            self.eth_combo.setCurrentText(current_eth)
        if current_wifi in self.wireless_interfaces:
            self.wifi_combo.setCurrentText(current_wifi)

    def show_error(self, title: str, message: str):
        """Show error message to user"""
        QMessageBox.critical(self, title, message)
        self.logger.error(f"{title}: {message}")

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)

        # Interface selection section
        interface_group = QGroupBox("Interface Selection")
        interface_layout = QVBoxLayout()
        
        # Ethernet interface selector
        eth_layout = QHBoxLayout()
        eth_layout.addWidget(QLabel("Ethernet Interface:"))
        self.eth_combo = QComboBox()
        self.eth_combo.addItems(self.ethernet_interfaces)
        eth_layout.addWidget(self.eth_combo)
        interface_layout.addLayout(eth_layout)
        
        # Wireless interface selector  
        wifi_layout = QHBoxLayout()
        wifi_layout.addWidget(QLabel("WiFi Interface:"))
        self.wifi_combo = QComboBox()
        self.wifi_combo.addItems(self.wireless_interfaces)
        wifi_layout.addWidget(self.wifi_combo)
        interface_layout.addLayout(wifi_layout)
        
        interface_group.setLayout(interface_layout)
        layout.addWidget(interface_group)

        # Command history section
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
        self.bettercap_list = QListWidget()
        layout.addWidget(self.bettercap_list)

        # === VERIFIED WORKING COMMANDS ===
        commands = [
            # --- Setup & Info Commands ---
            ("🔧 Install Caplets", "SETUP", "caplets.update", 
             "Install official caplets repository (REQUIRED)"),
             
            ("ℹ️ Check Version", "INFO", "-version",
             "Display Bettercap version and build info"),
             
            ("🔧 Test Interface", "TEST", "help",
             "Test if interface works and show help menu"),
             
            # --- Network Discovery ---
            ("📡 Show Network Hosts", "ETHERNET", "net.show",
             "Display discovered network hosts in table format"),
             
            ("🗑️ Clear Host List", "ETHERNET", "net.clear",
             "Clear the discovered hosts list"),
             
            ("🔍 Network Probe", "ETHERNET", "net.probe on",
             "Start active network scanning with ARP/UDP probes"),
             
            ("📊 Show Active Modules", "ETHERNET", "active",
             "Show which modules are currently running"),
             
            # --- WiFi Operations ---
            ("📶 WiFi Monitor Mode", "WIFI", "wifi.recon on",
             "Start WiFi scanning (requires monitor mode capable interface)"),
             
            ("📶 Stop WiFi Monitor", "WIFI", "wifi.recon off", 
             "Stop WiFi scanning"),
             
            ("📋 Show WiFi Networks", "WIFI", "wifi.show",
             "Display discovered WiFi access points"),
             
            ("🗑️ Clear WiFi List", "WIFI", "wifi.clear",
             "Clear discovered WiFi networks"),
             
            ("📡 WiFi Deauth Attack", "WIFI", "wifi.deauth {target}",
             "Send deauthentication frames to target"),
             
            ("📡 WiFi Beacon Attack", "WIFI", "wifi.beacon {ssid}",
             "Create fake WiFi access point"),
             
            # --- Web Interface ---
            ("🌐 Start Web UI", "CAPLET", "http-ui",
             "Start web interface at http://127.0.0.1:80 (user: user, pass: pass)"),
             
            ("🌐 Stop Web UI", "STOP", "http-ui",
             "Stop the web interface"),
             
            # --- Interactive Session ---
            ("💻 Interactive Mode", "INTERACTIVE", "",
             "Launch full interactive session (use 'help' command inside)"),
             
            # --- MITM Attacks ---
            ("⚔️ ARP Spoofing Attack", "MANUAL", "set arp.spoof.targets {target}; arp.spoof on",
             "Start ARP spoofing/MITM attack on target"),
             
            ("🕷️ HTTP Proxy", "MANUAL", "http.proxy on",
             "Start HTTP transparent proxy for traffic interception"),
             
            ("🔒 HTTPS Proxy", "MANUAL", "https.proxy on",
             "Start HTTPS transparent proxy"),
             
            ("🌐 DNS Spoofing", "MANUAL", "set dns.spoof.domains example.com; set dns.spoof.address 1.2.3.4; dns.spoof on",
             "Start DNS spoofing (redirect domains to your IP)"),
             
            # --- Packet Analysis ---
            ("📦 Packet Sniffer", "MANUAL", "net.sniff on",
             "Start packet sniffing and credential harvesting"),
             
            ("📊 Show Sniffed Data", "MANUAL", "net.sniff show",
             "Display captured credentials and data"),
             
            ("🗑️ Clear Sniffed Data", "MANUAL", "net.sniff clear",
             "Clear captured data"),
             
            # --- Events & Logging ---
            ("📝 Show Events", "MANUAL", "events.show",
             "Display captured events and logs"),
             
            ("🗑️ Clear Events", "MANUAL", "events.clear",
             "Clear event history"),
             
            # --- Advanced Modules ---
            ("🎯 HID Attack", "MANUAL", "hid.script {script}",
             "Execute HID attack script"),
             
            ("📱 BLE Scanner", "MANUAL", "ble.recon on",
             "Start Bluetooth Low Energy scanning"),
             
            ("📱 BLE Show", "MANUAL", "ble.show",
             "Display discovered BLE devices"),
             
            ("📱 BLE Clear", "MANUAL", "ble.clear",
             "Clear BLE device list"),
             
            # --- Custom Caplets ---
            ("🎯 Run Custom Caplet", "CAPLET", "{caplet}",
             "Execute a custom caplet file"),
             
            # --- Manual Commands Section ---
            ("════ MANUAL COMMANDS (Copy & Paste) ════", "SECTION", "",
             "Commands below work best when run manually in terminal"),
             
            ("⚙️ Set Module Parameter", "MANUAL", "set {module}.{param} {value}",
             "Configure module parameters"),
             
            ("📊 Show Module Info", "MANUAL", "{module}.show",
             "Display module information and status"),
             
            ("🔄 Restart Module", "MANUAL", "{module}.reload",
             "Restart a running module"),
             
            ("⏹️ Stop Module", "MANUAL", "{module}.off",
             "Stop a running module"),
             
            ("▶️ Start Module", "MANUAL", "{module}.on",
             "Start a stopped module"),
             
            # --- Help & Documentation ---
            ("❓ Show Module Help", "MANUAL", "{module}.help",
             "Display help for specific module"),
             
            ("📚 List All Modules", "MANUAL", "modules.show",
             "Show all available modules"),
             
            ("📖 Show Module Info", "MANUAL", "module.show {module}",
             "Display detailed module information")
        ]

        # Add commands to the list widget
        for display_text, cmd_type, command, tip in commands:
            item = QListWidgetItem(display_text)
            item.setData(Qt.ItemDataRole.UserRole, (cmd_type, command))
            item.setToolTip(tip)
            self.bettercap_list.addItem(item)

        self.bettercap_list.itemDoubleClicked.connect(self.on_item_double_clicked)

        # Button layout
        btn_layout = QHBoxLayout()
        layout.addLayout(btn_layout)

        self.btn_run = QPushButton("▶️ Run Selected")
        self.btn_run.clicked.connect(self.run_selected_command)
        btn_layout.addWidget(self.btn_run)

        self.btn_stop = QPushButton("⏹️ Stop Selected")
        self.btn_stop.clicked.connect(self.stop_selected_command)
        btn_layout.addWidget(self.btn_stop)
        
        self.btn_copy = QPushButton("📋 Copy Manual Command")
        self.btn_copy.clicked.connect(self.copy_manual_command)
        btn_layout.addWidget(self.btn_copy)

    def get_interface_for_command(self, cmd_type):
        """Get the appropriate interface for the command type"""
        if cmd_type == "WIFI":
            return self.wifi_combo.currentText()
        else:
            return self.eth_combo.currentText()

    def copy_manual_command(self):
        """Copy manual commands to clipboard for easy paste into terminal"""
        item = self.bettercap_list.currentItem()
        if not item:
            if self.parent_main is not None:
                self.parent_main.log_bettercap("No command selected.")
            else:
                print("No command selected.")
            return
            
        cmd_type, command = item.data(Qt.ItemDataRole.UserRole)
        
        if cmd_type == "MANUAL":
            iface = self.get_interface_for_command(cmd_type)
            target = self.parent_main.get_global_target() if hasattr(self.parent_main, "get_global_target") else "192.168.1.1"
            
            try:
                # Validate all components
                validated_iface = SecurityValidator.validate_interface(iface)
                validated_target = SecurityValidator.validate_ip_address(target)
                validated_cmd = SecurityValidator.validate_command(command)
                
                # Build full command
                full_cmd = f"sudo bettercap -iface {validated_iface} -eval \"{validated_cmd.format(target=validated_target)}\""
                
                # Try to copy to clipboard
                try:
                    pyperclip = __import__('pyperclip')
                    pyperclip.copy(full_cmd)
                    if self.parent_main is not None:
                        self.parent_main.log_bettercap(f"✅ Copied to clipboard: {full_cmd}")
                    else:
                        print(f"✅ Copied to clipboard: {full_cmd}")
                except (ImportError, Exception):
                    if self.parent_main is not None:
                        self.parent_main.log_bettercap("="*60)
                        self.parent_main.log_bettercap("📋 MANUAL COMMAND (copy this):")
                        self.parent_main.log_bettercap(full_cmd)
                        self.parent_main.log_bettercap("="*60)
                        self.parent_main.log_bettercap("💡 Tip: Install 'pyperclip' for automatic clipboard copy")
            except SecurityException as e:
                self.show_error("Security Error", str(e))
                return

    def on_item_double_clicked(self, item):
        if not item:
            return
            
        cmd_type, command = item.data(Qt.ItemDataRole.UserRole)
        
        # Handle different command types
        if cmd_type in ["MANUAL", "SECTION"]:
            self.copy_manual_command()
        else:
            self.run_selected_command()

    def run_selected_command(self):
        item = self.bettercap_list.currentItem()
        if not item:
            if self.parent_main is not None:
                self.parent_main.log_bettercap("No command selected.")
            else:
                print("No command selected.")
            return
            
        cmd_type, command = item.data(Qt.ItemDataRole.UserRole)
        
        # Handle manual commands
        if cmd_type in ["MANUAL", "SECTION"]:
            self.copy_manual_command()
            return
            
        self.run_command(cmd_type, command)

    def stop_selected_command(self):
        item = self.bettercap_list.currentItem()
        if not item:
            if self.parent_main is not None:
                self.parent_main.log_bettercap("No command selected.")
            else:
                print("No command selected.")
            return
            
        cmd_type, command = item.data(Qt.ItemDataRole.UserRole)
        
        # Build command string to find in running commands
        iface = self.get_interface_for_command(cmd_type)
        
        if cmd_type == "SETUP":
            cmd_str = f"bettercap -iface {iface} -eval \"caplets.update\""
        elif cmd_type == "CAPLET":
            cmd_str = f"bettercap -iface {iface} -caplet {command}"
        elif cmd_type == "INTERACTIVE":
            cmd_str = f"bettercap -iface {iface}"
        elif cmd_type == "INFO":
            cmd_str = f"bettercap {command}"
        else:
            cmd_str = f"bettercap -iface {iface} -eval \"{command}\""
            
        if cmd_str in self.running_commands:
            self.stop_command(cmd_str)
        else:
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"'{cmd_str}' not running.")
            else:
                print(f"'{cmd_str}' not running.")

    def run_command(self, cmd_type, command):
        """Execute a Bettercap command with proper validation and security checks"""
        if not command and cmd_type != "INTERACTIVE":
            return
        iface = self.get_interface_for_command(cmd_type)
        if not self.validate_interface(iface, cmd_type):
            return
        # Build command based on type
        try:
            cmd_args = self.build_command(cmd_type, command, iface)
            if not cmd_args:  # Empty list for STOP commands
                return
            cmd_str = " ".join(cmd_args)  # For logging and history
        except ValueError as e:
            self.show_error("Command Error", str(e))
            return
        # Check if command is already running
        if cmd_str in self.running_commands:
            self.logger.warning(f"Command already running: {cmd_str}")
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"'{cmd_str}' is already running.")
            else:
                print(f"'{cmd_str}' is already running.")
            return
        # Log command start
        self.logger.info(f"Starting command: {cmd_str}")
        if self.parent_main is not None:
            self.parent_main.log_bettercap(f"[*] Starting: {cmd_str}")
        else:
            print(f"[*] Starting: {cmd_str}")
        self.add_to_history(cmd_str)
        # Create and start command thread
        try:
            thread = ExternalProcessThread(cmd_args, timeout=self.config['command_timeout'])
            if self.parent_main is not None:
                thread.output_signal.connect(self.parent_main.log_bettercap)
                thread.output_signal.connect(self.on_bettercap_output)
            else:
                thread.output_signal.connect(print)
            thread.finished_signal.connect(lambda code, c=cmd_str: self.on_command_finished(code, c))
            thread.error_signal.connect(lambda msg: self.handle_command_error(msg))
            thread.start()
            self.running_commands[cmd_str] = thread
        except Exception as e:
            self.logger.error(f"Failed to start Bettercap command: {e}")
            self.show_error("Bettercap Error", f"Failed to start Bettercap command: {e}")

    def validate_interface(self, interface: str, cmd_type: str) -> bool:
        """Validate interface for command type"""
        if not interface:
            self.show_error("Interface Error", "No interface selected")
            return False
            
        if interface not in self.ethernet_interfaces and interface not in self.wireless_interfaces:
            self.show_error("Interface Error", f"Interface {interface} not found")
            return False
            
        if cmd_type == "WIFI" and interface in self.wireless_interfaces:
            if not self.interface_capabilities.get(interface, {}).get('monitor_capable', False):
                self.show_error("Interface Error", 
                              f"Interface {interface} does not support monitor mode")
                return False
                
        return True

    def build_command(self, cmd_type: str, command: str, iface: str) -> List[str]:
        """Build Bettercap command with proper validation"""
        # Validate command type
        valid_types = ["SETUP", "CAPLET", "INTERACTIVE", "INFO", "TEST", "STOP", "WIFI", "ETHERNET"]
        if cmd_type not in valid_types:
            raise ValueError(f"Invalid command type: {cmd_type}")
            
        # Validate interface
        try:
            validated_iface = SecurityValidator.validate_interface(iface)
        except SecurityException as e:
            raise ValueError(str(e))
            
        # Build command arguments based on type
        if cmd_type == "SETUP":
            return SecurityValidator.build_command_args("bettercap", "-iface", validated_iface, "-eval", "caplets.update")
        elif cmd_type == "CAPLET":
            try:
                validated_caplet = SecurityValidator.validate_file_path(command)
                return SecurityValidator.build_command_args("bettercap", "-iface", validated_iface, "-caplet", validated_caplet)
            except SecurityException as e:
                raise ValueError(str(e))
        elif cmd_type == "INTERACTIVE":
            return SecurityValidator.build_command_args("bettercap", "-iface", validated_iface)
        elif cmd_type == "INFO":
            return SecurityValidator.build_command_args("bettercap", command)
        elif cmd_type == "TEST":
            try:
                validated_cmd = SecurityValidator.validate_command(command)
                return SecurityValidator.build_command_args("bettercap", "-iface", validated_iface, "-eval", validated_cmd)
            except SecurityException as e:
                raise ValueError(str(e))
        elif cmd_type == "STOP":
            # Find and stop the corresponding service
            for running_cmd in list(self.running_commands.keys()):
                if command in running_cmd:
                    self.stop_command(running_cmd)
            return []
        else:
            try:
                validated_cmd = SecurityValidator.validate_command(command)
                return SecurityValidator.build_command_args("bettercap", "-iface", validated_iface, "-eval", validated_cmd)
            except SecurityException as e:
                raise ValueError(str(e))

    def is_safe_command(self, command: str) -> bool:
        """Check if command contains only safe characters"""
        # Allow alphanumeric, basic punctuation, and common command characters
        safe_pattern = r'^[a-zA-Z0-9\s\.\,\;\:\-\_\+\=\@\#\$\^\*\(\)\{\}\[\]\"\'\`]+$'
        return bool(re.match(safe_pattern, command))

    def handle_command_error(self, error_msg: str):
        """Handle command execution errors"""
        self.logger.error(f"Command error: {error_msg}")
        self.show_error("Command Error", error_msg)

    def stop_command(self, cmd_str):
        """Stop a running command with proper cleanup"""
        thr = self.running_commands.get(cmd_str)
        if thr:
            self.logger.info(f"Stopping command: {cmd_str}")
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"[*] Stopping: {cmd_str}")
            else:
                print(f"[*] Stopping: {cmd_str}")
            thr.stop()
            del self.running_commands[cmd_str]
            
            # Cleanup any temporary files
            self.cleanup_command_files(cmd_str)
        else:
            self.logger.warning(f"No thread found for command: {cmd_str}")
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"No thread found for '{cmd_str}'")
            else:
                print(f"No thread found for '{cmd_str}'")

    def cleanup_command_files(self, cmd_str: str):
        """Clean up any temporary files created by the command"""
        try:
            # Add cleanup logic for specific command types
            if "net.sniff" in cmd_str:
                # Clean up packet capture files
                pass
            elif "wifi.recon" in cmd_str:
                # Clean up WiFi scan files
                pass
        except Exception as e:
            self.logger.error(f"Failed to cleanup files for {cmd_str}: {e}")

    def on_command_finished(self, exit_code, cmd_str):
        """Handle command completion with proper logging"""
        if cmd_str in self.running_commands:
            del self.running_commands[cmd_str]
            
        # Log completion
        self.logger.info(f"Command finished: {cmd_str} (exit code: {exit_code})")
            
        # Special completion messages
        if "caplets.update" in cmd_str:
            if exit_code == 0:
                self.logger.info("Caplets installed successfully")
                if self.parent_main is not None:
                    self.parent_main.log_bettercap("✅ Caplets installed successfully!")
                    self.parent_main.log_bettercap("💡 You can now use Interactive Mode or Manual commands")
                else:
                    print("✅ Caplets installed successfully!")
                    print("💡 You can now use Interactive Mode or Manual commands")
            else:
                self.logger.error("Caplets installation failed")
                if self.parent_main is not None:
                    self.parent_main.log_bettercap("❌ Caplets installation failed!")
                else:
                    print("❌ Caplets installation failed!")
                
        if self.parent_main is not None:
            self.parent_main.log_bettercap(f"[+] '{cmd_str}' finished (exit code {exit_code}).")
        else:
            print(f"[+] '{cmd_str}' finished (exit code {exit_code}).")

    def start_bettercap_checks(self):
        # Show progress dialog
        self.progress_dialog = QProgressDialog("Checking Bettercap version and updating caplets...", "", 0, 0, self)
        self.progress_dialog.setWindowTitle("Bettercap Initialization")
        self.progress_dialog.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.progress_dialog.setCancelButtonText("")
        self.progress_dialog.show()
        from PyQt6.QtCore import QThread, pyqtSignal, QObject
        class BettercapCheckWorker(QObject):
            finished = pyqtSignal(bool, bool, str)
            def __init__(self, parent_panel):
                super().__init__()
                self.parent_panel = parent_panel
            def run(self):
                try:
                    version_ok = self.parent_panel.check_bettercap_version()
                except Exception as e:
                    self.parent_panel.logger.error(f"Bettercap version check failed: {e}")
                    version_ok = False
                try:
                    caplets_ok = self.parent_panel.update_caplets()
                except Exception as e:
                    self.parent_panel.logger.error(f"Caplets update failed: {e}")
                    caplets_ok = False
                msg = ""
                if not version_ok:
                    msg += "Bettercap version check failed. Some features may not work.\n"
                if not caplets_ok:
                    msg += "Caplets update failed. Some features may not work."
                self.finished.emit(version_ok, caplets_ok, msg)
        self._bc_worker = BettercapCheckWorker(self)
        self._bc_thread = QThread()
        self._bc_worker.moveToThread(self._bc_thread)
        self._bc_thread.started.connect(self._bc_worker.run)
        self._bc_worker.finished.connect(self.on_bettercap_checks_finished)
        self._bc_worker.finished.connect(self._bc_thread.quit)
        self._bc_worker.finished.connect(self._bc_worker.deleteLater)
        self._bc_thread.finished.connect(self._bc_thread.deleteLater)
        self._bc_thread.start()

    def on_bettercap_checks_finished(self, version_ok, caplets_ok, msg):
        if hasattr(self, 'progress_dialog'):
            self.progress_dialog.close()
            del self.progress_dialog
        if msg:
            self.show_error("Bettercap Initialization Warning", msg)

    def check_bettercap_version(self):
        try:
            result = subprocess.run(['bettercap', '-version'], 
                                  capture_output=True, text=True, timeout=10)
            version_match = re.search(r'v(\d+\.\d+\.\d+)', result.stdout)
            if version_match:
                current_version = version_match.group(1)
                self.logger.info(f"Detected Bettercap version: {current_version}")
                required_version = self.config['version']
                if current_version != required_version:
                    self.logger.error(f"Bettercap version mismatch. Required: {required_version}, Found: {current_version}")
                    return False
                return True
            else:
                self.logger.error("Could not detect Bettercap version")
                return False
        except Exception as e:
            self.logger.error(f"Version check failed: {e}")
            return False

    def update_caplets(self):
        try:
            if self.parent_main is not None:
                self.parent_main.log_bettercap("🔧 Updating Bettercap caplets...")
            else:
                print("🔧 Updating Bettercap caplets...")
            self.logger.info("Updating Bettercap caplets...")
            result = subprocess.run(
                ['bettercap', '-eval', 'caplets.update'],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                self.logger.info("Caplets updated successfully")
                if self.parent_main is not None:
                    self.parent_main.log_bettercap("✅ Caplets updated successfully!")
                else:
                    print("✅ Caplets updated successfully!")
                return True
            else:
                self.logger.error(f"Caplets update failed: {result.stderr}")
                if self.parent_main is not None:
                    self.parent_main.log_bettercap("❌ Caplets update failed!")
                    self.parent_main.log_bettercap(result.stderr)
                else:
                    print("❌ Caplets update failed!")
                    print(result.stderr)
                return False
        except Exception as e:
            self.logger.error(f"Caplets update error: {e}")
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"❌ Caplets update error: {str(e)}")
            else:
                print(f"❌ Caplets update error: {str(e)}")
            return False

    def add_to_history(self, cmd_str: str):
        """Add command to history"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        item = QListWidgetItem(f"[{timestamp}] {cmd_str}")
        self.history_list.insertItem(0, item)  # Add to top
        
        # Save to config
        if 'command_history' not in self.config:
            self.config['command_history'] = []
        self.config['command_history'].insert(0, {
            'timestamp': timestamp,
            'command': cmd_str
        })
        self.save_config()

    def clear_history(self):
        """Clear command history"""
        self.history_list.clear()
        if 'command_history' in self.config:
            self.config['command_history'] = []
        self.save_config()

    def save_history(self):
        """Save command history to file"""
        try:
            history_file = os.path.expanduser("~/.config/swisscyberknife/bettercap_history.txt")
            with open(history_file, 'w') as f:
                for i in range(self.history_list.count()):
                    f.write(self.history_list.item(i).text() + '\n')
            self.logger.info(f"Command history saved to {history_file}")
            if self.parent_main is not None:
                self.parent_main.log_bettercap(f"✅ Command history saved to {history_file}")
            else:
                print(f"✅ Command history saved to {history_file}")
        except Exception as e:
            self.logger.error(f"Failed to save history: {e}")
            self.show_error("Save Error", f"Failed to save command history: {str(e)}")

    def closeEvent(self, a0):
        # Wait for all interface threads to finish
        for thread in self.interface_threads:
            thread.wait()
        a0.accept()

    def register_device(self, ip, hostname, ports, source, services):
        print(f"[DEBUG][BettercapPanel] register_device: ip={ip}, hostname={hostname}, ports={ports}, source={source}, services={services}")
        if self.parent_main:
            self.parent_main.register_device(
                ip=ip,
                hostname=hostname,
                ports=ports,
                source=source,
                services=services
            )

    def on_bettercap_output(self, output):
        print(f"[DEBUG][BettercapPanel] Output: {output}")
        # Only parse if the last command was net.show or net.probe on
        if not hasattr(self, 'last_command_type'):
            self.last_command_type = None
        net_cmd_running = any('net.show' in k or 'net.probe' in k for k in self.running_commands)
        if not net_cmd_running:
            return
        # Example net.show output line:
        # 192.168.1.10  00:11:22:33:44:55  myhost [optional_vendor] [optional_os]
        m = re.match(r'^(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:]{17})\s+(\S+)?(?:\s+\[(.*?)\])?(?:\s+\[(.*?)\])?', output)
        if m:
            ip = m.group(1)
            mac = m.group(2)
            hostname = m.group(3) if m.group(3) else ip
            vendor = m.group(4) if m.group(4) else None
            os_info = m.group(5) if m.group(5) else None
            ports = []
            print(f"[DEBUG][BettercapPanel] Registering device: ip={ip}, hostname={hostname}, ports={ports}, source='bettercap', services=None, vendor={vendor}, os_info={os_info}")
            self.register_device(ip=ip, hostname=hostname, ports=ports, source='bettercap', services=None)
        else:
            # Log unexpected output
            msg = f"[BettercapPanel] Unparsed output: {output}"
            print(msg)
            if self.parent_main:
                self.parent_main.log_bettercap(msg)

    def is_tool_available(self, tool_name):
        """Check if a tool is available in PATH"""
        return shutil.which(tool_name) is not None

    def cleanup_threads(self):
        # Wait for all interface threads to finish
        if getattr(self, 'interface_threads', None):
            for thr in self.interface_threads:
                thr.wait()
        # Stop and wait for all running command threads
        if getattr(self, 'running_commands', None):
            for _, thr in list(self.running_commands.items()):
                thr.stop()
                thr.wait()
            self.running_commands.clear()

if __name__ == "__main__":
    import sys
    from PyQt6.QtWidgets import QApplication
    app = QApplication(sys.argv)
    window = BettercapPanel(parent_main=None)
    window.show()
    sys.exit(app.exec())