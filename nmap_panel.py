from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QTreeWidget, QTreeWidgetItem,
    QPushButton, QLineEdit, QHBoxLayout, QCheckBox, QProgressDialog
)
from PyQt6.QtCore import Qt
import nmap
import re
import shutil
import sqlite3

from external_process_thread import ExternalProcessThread

class NmapPanel(QWidget):
    """
    Nmap with categories in a QTreeWidget.
    Each category has child scans with parentheses for flags.
    """
    def __init__(self, parent_main):
        super().__init__()
        self.parent_main = parent_main
        self.process_thread = None
        self.nmap_output_buffer = []  # Buffer for accumulating output
        # Check for nmap binary
        if not self.is_tool_available('nmap'):
            self.init_ui()
            self.setDisabled(True)
            if self.parent_main:
                self.parent_main.log_nmap("The 'nmap' binary is not installed or not in your PATH. Please install Nmap to use this panel.")
            return
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        self.setLayout(layout)

        # A QTreeWidget for categories
        self.nmap_tree = QTreeWidget()
        self.nmap_tree.setHeaderHidden(True)
        layout.addWidget(self.nmap_tree)

        categories = {
            "Host Discovery": [
                ("Ping Scan (-sn)", "No port scan, discover live hosts."),
                ("List Scan (-sL)", "Lists targets without sending real probes."),
                ("ARP Ping Scan (-PR)", "Discover hosts using ARP ping."),
                ("ICMP Echo Scan (-PE)", "Send ICMP echo requests to discover hosts."),
                ("ICMP Timestamp Scan (-PP)", "Send ICMP timestamp requests to discover hosts."),
                ("ICMP Address Mask Scan (-PM)", "Send ICMP address mask requests to discover hosts."),
                ("UDP Ping Scan (-PU)", "Send UDP packets to discover hosts."),
                ("TCP Ping Scan (-PT)", "Send TCP SYN packets to discover hosts."),
                ("SCTP INIT Ping Scan (-PY)", "Send SCTP INIT packets to discover hosts."),
                ("IP Protocol Ping Scan (-PO)", "Send IP protocol packets to discover hosts."),
                ("Traceroute Only (--traceroute)", "Perform traceroute to each target."),
                ("Broadcast Ping (--script=broadcast-ping)", "Discover hosts using broadcast ping script."),
            ],
            "Basic / Common": [
                ("Quick Scan (-T4 -F)", "Fast scan top 100 ports."),
                ("Full Port Scan (-p-)", "Scan all 65535 TCP ports."),
                ("Default Scripts (-sC)", "Default safe NSE scripts."),
                ("TCP Connect Scan (-sT)", "Full TCP handshake."),
                ("Stealth SYN Scan (-sS)", "Half-open SYN approach."),
                ("Aggressive Scan (-T4 -A)", "Aggressive scan with OS, version, script, and traceroute."),
                ("Service Version Scan (-sV)", "Detect service versions on open ports."),
                ("Top 1000 Ports (--top-ports 1000)", "Scan the top 1000 most common ports."),
                ("Scan with Fragmentation (-f)", "Send fragmented packets to evade firewalls."),
                ("Scan with Decoys (-D RND:10)", "Use random decoys to mask your IP."),
                ("Scan with Spoofed MAC (--spoof-mac 0)", "Spoof MAC address during scan."),
                ("Scan with Custom MTU (--mtu 24)", "Set custom MTU for packets."),
                ("Scan with Random Source Port (--source-port 53)", "Use a random source port (e.g., 53)."),
                ("Scan with IPv6 (-6)", "Scan IPv6 addresses."),
                ("Scan with No DNS (-n)", "Do not resolve hostnames."),
            ],
            "Service / OS Detection": [
                ("Service/OS Detect (-A)", "OS detect, version detection, default scripts, traceroute."),
                ("Version Detection (-sV)", "Identify service versions on open ports."),
                ("OS Scan Only (-O)", "Detect remote operating system."),
                ("Aggressive OS Scan (-A -O)", "Aggressive scan with OS detection."),
                ("Uptime Detection (--uptime)", "Detect host uptime."),
                ("RPC Scan (--script=rpcinfo)", "Detect RPC services."),
                ("SMB OS Discovery (--script=smb-os-discovery)", "Detect OS via SMB."),
                ("HTTP Methods Detection (--script=http-methods)", "Detect supported HTTP methods."),
                ("SSL Cert Info (--script=ssl-cert)", "Get SSL certificate info."),
                ("DNS Service Discovery (--script=dns-service-discovery)", "Discover DNS services."),
                ("SNMP Info (--script=snmp-info)", "Gather SNMP information."),
                ("FTP Bounce Scan (-b)", "Check for FTP bounce vulnerabilities."),
                ("IP ID Sequence Guessing (-iR)", "Guess IP ID sequence generation."),
            ],
            "Advanced / Stealth": [
                ("Null Scan (-sN)", "No TCP flags set."),
                ("Fin Scan (-sF)", "Only FIN flag."),
                ("Xmas Scan (-sX)", "FIN, PSH, URG set."),
                ("ACK Scan (-sA)", "Distinguish filtered vs unfiltered."),
                ("IP Protocol Scan (-sO)", "Check which IP protocols are supported."),
                ("Fragmentation Scan (-f)", "Send fragmented packets."),
                ("Idle Zombie Scan (-sI <zombie>)", "Scan using a zombie host to hide your IP."),
                ("Window Scan (-sW)", "TCP window scan for open/closed ports."),
                ("Maimon Scan (-sM)", "Maimon TCP scan for firewall evasion."),
                ("Custom Data Length (--data-length 50)", "Send packets with custom data length."),
                ("Scan with Randomize Hosts (--randomize-hosts)", "Randomize scan order of hosts."),
                ("Scan with Timing Template (-T0)", "Paranoid scan timing for stealth."),
                ("Scan with No Ping (-Pn)", "Skip host discovery (treat all as up)."),
                ("Scan with Max Retries (--max-retries 1)", "Limit probe retries for stealth."),
            ],
            "Comprehensive / Aggressive": [
                ("Aggressive+OS+Scripts (-T4 -A -O)", "Combines OS detect, version, default scripts, T4 timing."),
                ("Comprehensive (-p- -A)", "All TCP ports plus OS detect, default scripts."),
                ("Slow Comprehensive (--scan-delay 1s -sS -p- -A)", "Comprehensive but slower to avoid detection."),
                ("Top Ports + Vuln (--top-ports 200 -sV --script=vulners)", "Scan top 200 ports plus vulnerability checks."),
                ("Full UDP Scan (-sU -p-)", "Scan all UDP ports."),
                ("Aggressive UDP Scan (-sU -A)", "Aggressive UDP scan with OS and version detection."),
                ("Comprehensive with Traceroute (-A --traceroute)", "Aggressive scan with traceroute."),
                ("Comprehensive with Timing (-A -T5)", "Aggressive scan with fastest timing."),
                ("Comprehensive with Output (-A -oA output)", "Aggressive scan with output to all formats."),
                ("Comprehensive with NSE (--script=default,vuln)", "Aggressive scan with default and vuln scripts."),
                ("Comprehensive with IPv6 (-6 -A)", "Aggressive scan for IPv6 targets."),
                ("Comprehensive with Decoys (-A -D RND:5)", "Aggressive scan with decoys."),
                ("Comprehensive with Custom MTU (-A --mtu 32)", "Aggressive scan with custom MTU."),
            ],
            "UDP / IP Protocol": [
                ("UDP Scan (-sU)", "Scans UDP ports, slower but important."),
                ("IP Protocol Scan (-sO)", "Which IP protocols (ICMP, TCP, etc.) are supported?"),
                ("UDP Top Ports (--top-ports 100 -sU)", "Scan top 100 UDP ports."),
                ("UDP Service Version (-sU -sV)", "UDP scan with service version detection."),
                ("UDP with Scripts (-sU --script=default)", "UDP scan with default scripts."),
                ("UDP with Aggressive Timing (-sU -T5)", "UDP scan with fastest timing."),
                ("UDP with Fragmentation (-sU -f)", "UDP scan with fragmented packets."),
                ("UDP with Decoys (-sU -D RND:5)", "UDP scan with decoys."),
                ("UDP with Custom MTU (-sU --mtu 32)", "UDP scan with custom MTU."),
                ("UDP with Output (-sU -oA udp_output)", "UDP scan with output to all formats."),
                ("UDP with No Ping (-sU -Pn)", "UDP scan skipping host discovery."),
                ("UDP with Max Retries (-sU --max-retries 1)", "UDP scan with limited retries."),
            ],
            "NSE Script-Based": [
                ("HTTP Enum & Title (--script=http-enum,http-title)", "Enumerate web paths, retrieve page titles."),
                ("SSL Analysis (--script=ssl-enum-ciphers,ssl-cert -p443)", "Check SSL/TLS ciphers & cert info on 443."),
                ("SMB Shares & Users (--script=smb-enum-shares,smb-enum-users -p445)", "Enumerate Windows shares & user accounts."),
                ("DNS Bruteforce (--script=dns-brute)", "Brute force subdomains."),
                ("Vulners & Version Detect (--script=vulners -sV)", "Check known CVEs + version detection."),
                ("FTP Anonymous (--script=ftp-anon -p21)", "Check if FTP allows anonymous login."),
                ("HTTP robots.txt (--script=http-robots.txt -p80,443)", "Retrieve /robots.txt for hidden paths."),
                ("MySQL Empty Password (--script=mysql-empty-password -p3306)", "Check if MySQL root has empty password."),
                ("NFS Showmount (--script=nfs-showmount -p2049)", "List NFS exports."),
                ("SNMP Brute (--script=snmp-brute -p161)", "Brute force SNMP community strings."),
                ("SSH Auth Methods (--script=ssh-auth-methods -p22)", "Enumerate SSH authentication methods."),
                ("HTTP Slowloris (--script=http-slowloris -p80)", "Test for Slowloris DoS vulnerability."),
                ("SMB Vulnerabilities (--script=smb-vuln* -p445)", "Check for SMB vulnerabilities."),
                ("RDP NSE (--script=rdp-*)", "Run all RDP NSE scripts."),
                ("Oracle TNS Listener (--script=tnslsnr-version -p1521)", "Check Oracle TNS listener version."),
                ("POP3 Capabilities (--script=pop3-capabilities -p110)", "Enumerate POP3 server capabilities."),
                ("SMTP Open Relay (--script=smtp-open-relay -p25)", "Check for SMTP open relay."),
                ("Telnet Brute (--script=telnet-brute -p23)", "Brute force Telnet logins."),
            ],
        }

        # Build the tree
        for cat_name, scans in categories.items():
            cat_item = QTreeWidgetItem([cat_name])
            cat_item.setExpanded(True)
            self.nmap_tree.addTopLevelItem(cat_item)
            for (scan_text, tip) in scans:
                child_item = QTreeWidgetItem([scan_text])
                child_item.setToolTip(0, tip)
                cat_item.addChild(child_item)

        # Stats checkbox
        self.cb_stats = QCheckBox("Show Progress Stats (10s)")
        layout.addWidget(self.cb_stats)

        # Buttons row
        btn_layout = QHBoxLayout()
        layout.addLayout(btn_layout)

        self.btn_run = QPushButton("Run Selected")
        self.btn_run.clicked.connect(self.run_selected)
        btn_layout.addWidget(self.btn_run)

        self.btn_stop = QPushButton("Stop Scan")
        self.btn_stop.clicked.connect(self.stop_scan)
        btn_layout.addWidget(self.btn_stop)

    def parse_nmap_output(self, output: str):
        """Enhanced Nmap output parsing to capture all possible information"""
        print(f"[DEBUG][NmapPanel] Starting to parse Nmap output")
        
        # Regular expressions for different types of information
        host_pattern = r'^Nmap scan report for ([^ ]+)(?: \(([^)]+)\))?$'
        port_pattern = r'^(\d+)/(tcp|udp)\s+(\w+)\s+(.+?)(?:\s+\((.+?)\))?$'
        os_pattern = r'^OS details: (.+)$'
        running_pattern = r'^Running: (.+)$'
        device_type_pattern = r'^Device type: (.+)$'
        mac_pattern = r'^MAC Address: ([0-9A-F:]+) \((.+?)\)$'
        latency_pattern = r'^Host is up \(([\d\.]+)s latency\)\.$'
        traceroute_pattern = r'^(\d+)\s+([\d\.]+)\s+([\d\.]+)ms$'
        http_title_pattern = r'^\|_http-title: (.+)$'
        http_server_pattern = r'^\|_http-server-header: (.+)$'
        http_robots_pattern = r'^\|_robots.txt: (.+)$'
        ssl_cert_pattern = r'^\|_ssl-cert: (.+)$'
        ssl_ciphers_pattern = r'^\|_ssl-enum-ciphers: (.+)$'
        smb_os_pattern = r'^\|_smb-os-discovery: (.+)$'
        smb_shares_pattern = r'^\|_smb-enum-shares: (.+)$'
        smb_users_pattern = r'^\|_smb-enum-users: (.+)$'
        snmp_info_pattern = r'^\|_snmp-info: (.+)$'
        vuln_pattern = r'^\|_vulners: (.+)$'
        nse_script_pattern = r'^\|_(.+?): (.+)$'
        
        current_host = None
        current_hostname = None
        current_ports = []
        current_services = []
        current_os = None
        current_running = None
        current_device_type = None
        current_mac = None
        current_vendor = None
        current_latency = None
        current_traceroute = []
        current_http_info = {}
        current_smb_info = {}
        current_ssl_info = {}
        current_snmp_info = {}
        current_vulnerabilities = []
        
        for line in output.split('\n'):
            line = line.strip()
            if not line:
                continue
            
            # Host detection
            host_match = re.match(host_pattern, line)
            if host_match:
                # Save previous host if exists
                if current_host:
                    print(f"[DEBUG][NmapPanel] Registering previous host: {current_host}")
                    print(f"[DEBUG][NmapPanel] - OS: {current_os}")
                    print(f"[DEBUG][NmapPanel] - Device Type: {current_device_type}")
                    print(f"[DEBUG][NmapPanel] - Services: {current_services}")
                    self.register_device(
                        ip=current_host,
                        hostname=current_hostname if current_hostname else current_host,
                        ports=current_ports,
                        source='nmap',
                        services=current_services,
                        os_info=current_os or current_running,
                        mac_address=current_mac,
                        vendor=current_vendor,
                        latency=current_latency,
                        traceroute=current_traceroute,
                        device_type=current_device_type,
                        http_info=current_http_info,
                        smb_info=current_smb_info,
                        ssl_info=current_ssl_info,
                        snmp_info=current_snmp_info,
                        vulnerabilities=current_vulnerabilities
                    )
                # Support both 'Nmap scan report for <ip>' and 'Nmap scan report for <hostname> (<ip>)'
                if host_match.group(2):
                    current_hostname = host_match.group(1)
                    current_host = host_match.group(2)
                else:
                    current_hostname = host_match.group(1)
                    current_host = host_match.group(1)
                current_ports = []
                current_services = []
                current_os = None
                current_running = None
                current_device_type = None
                current_mac = None
                current_vendor = None
                current_latency = None
                current_traceroute = []
                current_http_info = {}
                current_smb_info = {}
                current_ssl_info = {}
                current_snmp_info = {}
                current_vulnerabilities = []
                continue
            
            # Port detection
            port_match = re.match(port_pattern, line)
            if port_match and current_host:
                port_num = int(port_match.group(1))
                protocol = port_match.group(2)
                state = port_match.group(3)
                service = port_match.group(4)
                version = port_match.group(5) if port_match.group(5) else None
                port_info = f"{port_num}/{protocol}"
                if state == 'open':
                    current_ports.append(port_info)
                    if service:
                        service_info = {
                            'port': port_info,
                            'name': service,
                            'version': version,
                            'state': state
                        }
                        current_services.append(service_info)
                continue
            
            # OS details
            os_match = re.match(os_pattern, line)
            if os_match and current_host:
                current_os = os_match.group(1)
                print(f"[DEBUG][NmapPanel] Found OS info for {current_host}: {current_os}")
                continue
            # Running (OS)
            running_match = re.match(running_pattern, line)
            if running_match and current_host:
                current_running = running_match.group(1)
                print(f"[DEBUG][NmapPanel] Found Running info for {current_host}: {current_running}")
                continue
            # Device type
            device_type_match = re.match(device_type_pattern, line)
            if device_type_match and current_host:
                current_device_type = device_type_match.group(1)
                print(f"[DEBUG][NmapPanel] Found Device Type for {current_host}: {current_device_type}")
                continue
            # MAC address
            mac_match = re.match(mac_pattern, line)
            if mac_match and current_host:
                current_mac = mac_match.group(1)
                current_vendor = mac_match.group(2)
                continue
            # Latency
            hostname_match = re.match(latency_pattern, line)
            if hostname_match and current_host:
                current_latency = float(hostname_match.group(1))
                continue
            # Traceroute
            traceroute_match = re.match(traceroute_pattern, line)
            if traceroute_match and current_host:
                current_traceroute.append(traceroute_match.group(2))
                continue
            # HTTP info
            http_title_match = re.match(http_title_pattern, line)
            if http_title_match:
                current_http_info['title'] = http_title_match.group(1)
                continue
            http_server_match = re.match(http_server_pattern, line)
            if http_server_match:
                current_http_info['server'] = http_server_match.group(1)
                continue
            http_robots_match = re.match(http_robots_pattern, line)
            if http_robots_match:
                current_http_info['robots_txt'] = http_robots_match.group(1)
                continue
            # SSL info
            ssl_cert_match = re.match(ssl_cert_pattern, line)
            if ssl_cert_match:
                current_ssl_info['cert'] = ssl_cert_match.group(1)
                continue
            ssl_ciphers_match = re.match(ssl_ciphers_pattern, line)
            if ssl_ciphers_match:
                current_ssl_info['ciphers'] = ssl_ciphers_match.group(1)
                continue
            # SMB info
            smb_os_match = re.match(smb_os_pattern, line)
            if smb_os_match:
                current_smb_info['os'] = smb_os_match.group(1)
                continue
            smb_shares_match = re.match(smb_shares_pattern, line)
            if smb_shares_match:
                current_smb_info['shares'] = smb_shares_match.group(1)
                continue
            smb_users_match = re.match(smb_users_pattern, line)
            if smb_users_match:
                current_smb_info['users'] = smb_users_match.group(1)
                continue
            # SNMP info
            snmp_info_match = re.match(snmp_info_pattern, line)
            if snmp_info_match:
                current_snmp_info['info'] = snmp_info_match.group(1)
                continue
            # Vulnerabilities
            vuln_match = re.match(vuln_pattern, line)
            if vuln_match:
                current_vulnerabilities.append({'name': 'vulners', 'description': vuln_match.group(1)})
                continue
            # Generic NSE script output
            nse_script_match = re.match(nse_script_pattern, line)
            if nse_script_match:
                script_name = nse_script_match.group(1)
                script_output = nse_script_match.group(2)
                current_vulnerabilities.append({'name': script_name, 'description': script_output})
                continue
        # Register the last host
        if current_host:
            self.register_device(
                ip=current_host,
                hostname=current_hostname if current_hostname else current_host,
                ports=current_ports,
                source='nmap',
                services=current_services,
                os_info=current_os or current_running,
                mac_address=current_mac,
                vendor=current_vendor,
                latency=current_latency,
                traceroute=current_traceroute,
                device_type=current_device_type,
                http_info=current_http_info,
                smb_info=current_smb_info,
                ssl_info=current_ssl_info,
                snmp_info=current_snmp_info,
                vulnerabilities=current_vulnerabilities
            )

    def register_device(self, ip, hostname=None, ports=None, source=None, services=None, 
                       os_info=None, mac_address=None, vendor=None, latency=None, traceroute=None,
                       device_type=None, http_info=None, smb_info=None, ssl_info=None, snmp_info=None, vulnerabilities=None):
        """Enhanced device registration with more information"""
        print(f"[DEBUG][NmapPanel] register_device: ip={ip}, hostname={hostname}, ports={ports}, "
              f"source={source}, services={services}, os_info={os_info}, mac_address={mac_address}, "
              f"vendor={vendor}, latency={latency}, traceroute={traceroute}, device_type={device_type}, "
              f"http_info={http_info}, smb_info={smb_info}, ssl_info={ssl_info}, snmp_info={snmp_info}, vulnerabilities={vulnerabilities}")
        
        if self.parent_main:
            self.parent_main.register_device(
                ip=ip,
                hostname=hostname,
                ports=ports,
                source=source,
                services=services,
                os_info=os_info,
                mac_address=mac_address,
                vendor=vendor,
                latency=latency,
                traceroute=traceroute,
                device_type=device_type,
                http_info=http_info,
                smb_info=smb_info,
                ssl_info=ssl_info,
                snmp_info=snmp_info,
                vulnerabilities=vulnerabilities
            )

    def run_selected(self):
        selected_item = self.nmap_tree.currentItem()
        if not selected_item:
            self.parent_main.log_nmap("No Nmap scan selected.")
            return
        if not selected_item.parent():
            self.parent_main.log_nmap("Please expand a category and select a specific scan.")
            return
        text = selected_item.text(0)
        options_part = ""
        if "(" in text and ")" in text:
            options_part = text.split("(")[-1].split(")")[0].strip()
        target = self.parent_main.get_global_target()
        if not target:
            self.parent_main.log_nmap("Please enter a target in the global box.")
            return
        ports = self.parent_main.get_global_ports()
        cmd_list = ["nmap"]
        if self.cb_stats.isChecked():
            cmd_list.extend(["--stats-every", "10s"])
        if options_part:
            cmd_list.extend(options_part.split())
        cmd_list.append(target)
        if ports:
            cmd_list.extend(["-p", ports])
        cmd_str = " ".join(cmd_list)
        self.parent_main.log_nmap(f"[*] Running: {cmd_str}")
        # --- Add scan result to database ---
        self.current_scan_id = self.parent_main.add_scan_result(
            tool_name="nmap",
            target=target,
            parameters=" ".join(cmd_list[1:])  # skip 'nmap' itself
        )
        # Show progress dialog
        self.progress_dialog = QProgressDialog("Running Nmap scan...", "", 0, 0, self)
        self.progress_dialog.setWindowTitle("Nmap Scan")
        self.progress_dialog.setWindowModality(Qt.WindowModality.NonModal)
        self.progress_dialog.setCancelButtonText("")  # Hide cancel button
        self.progress_dialog.show()
        try:
            self.process_thread = ExternalProcessThread(cmd_list)
            self.process_thread.output_signal.connect(self.on_nmap_output)
            self.process_thread.finished_signal.connect(self.on_nmap_finished)
            self.process_thread.error_signal.connect(self.handle_command_error)
            self.process_thread.start()
        except Exception as e:
            self.parent_main.log_nmap(f"[ERROR] Failed to start Nmap scan: {e}")
            if hasattr(self, 'progress_dialog'):
                self.progress_dialog.close()

    def on_nmap_output(self, output):
        """Handle Nmap output in real-time"""
        self.parent_main.log_nmap(output)
        self.nmap_output_buffer.append(output)
        # Do NOT call parse_nmap_output here

    def on_nmap_finished(self, exit_code):
        self.parent_main.log_nmap(f"[+] Nmap finished (exit code {exit_code}).\n")
        full_output = '\n'.join(self.nmap_output_buffer)
        self.parse_nmap_output(full_output)
        # --- Update scan result in database ---
        if hasattr(self, 'current_scan_id'):
            self.parent_main.update_scan_result(
                scan_id=self.current_scan_id,
                output=full_output,
                error=None if exit_code == 0 else f"Exit code: {exit_code}",
                status="finished" if exit_code == 0 else "error"
            )
            del self.current_scan_id
        self.nmap_output_buffer = []
        self.process_thread = None
        if hasattr(self, 'progress_dialog'):
            self.progress_dialog.close()
            del self.progress_dialog

    def stop_scan(self):
        if self.process_thread:
            self.parent_main.log_nmap("[*] Stopping Nmap scan...")
            self.process_thread.stop()
            self.process_thread = None
        else:
            self.parent_main.log_nmap("No Nmap scan is running.")

    def is_tool_available(self, tool_name):
        """Check if a tool is available in PATH"""
        return shutil.which(tool_name) is not None

    def cleanup_threads(self):
        if hasattr(self, 'process_thread') and self.process_thread:
            self.process_thread.wait()
            self.process_thread = None

    def handle_command_error(self, error_msg: str):
        self.parent_main.log_nmap(f"[ERROR] {error_msg}")

    def refresh_interfaces(self):
        # No-op for now; could be extended to update interface selection if needed
        pass
