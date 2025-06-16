import sqlite3
import json
import logging
import os
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Any, Tuple, Union
from PyQt6.QtCore import QObject, pyqtSignal

logger = logging.getLogger('DatabaseManager')

class DatabaseError(Exception):
    """Custom exception for database-related errors"""
    pass

class DatabaseManager(QObject):
    """
    Manages SQLite database for persistent storage of scan results,
    device information, and other data.
    """
    
    # Signals
    device_added = pyqtSignal(dict)  # Device info
    device_updated = pyqtSignal(dict)  # Device info
    scan_result_added = pyqtSignal(str, dict)  # Tool name, result
    error_occurred = pyqtSignal(str)  # Error message
    
    def __init__(self, db_path: Optional[str] = None):
        super().__init__()
        if db_path is None:
            db_path = os.path.expanduser("~/.config/swisscyberknife/database.sqlite")
            
        self.db_path = db_path
        self._init_database()
        
    def _init_database(self):
        """Initialize database schema"""
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Create devices table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS devices (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT NOT NULL,
                        hostname TEXT,
                        mac_address TEXT,
                        vendor TEXT,
                        os_info TEXT,
                        latency REAL,
                        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        status TEXT DEFAULT 'active',
                        notes TEXT,
                        device_type TEXT,
                        UNIQUE(ip_address)
                    )
                """)
                
                # Create ports table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS ports (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_number INTEGER NOT NULL,
                        protocol TEXT NOT NULL,
                        service TEXT,
                        version TEXT,
                        state TEXT,
                        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (device_id) REFERENCES devices(id),
                        UNIQUE(device_id, port_number, protocol)
                    )
                """)
                
                # Create services table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS services (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_id INTEGER,
                        name TEXT NOT NULL,
                        version TEXT,
                        state TEXT,
                        banner TEXT,
                        first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (device_id) REFERENCES devices(id),
                        FOREIGN KEY (port_id) REFERENCES ports(id),
                        UNIQUE(device_id, port_id, name)
                    )
                """)
                
                # Create vulnerabilities table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS vulnerabilities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_id INTEGER,
                        service_id INTEGER,
                        name TEXT NOT NULL,
                        severity TEXT,
                        description TEXT,
                        cve_id TEXT,
                        discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        status TEXT DEFAULT 'open',
                        FOREIGN KEY (device_id) REFERENCES devices(id),
                        FOREIGN KEY (port_id) REFERENCES ports(id),
                        FOREIGN KEY (service_id) REFERENCES services(id)
                    )
                """)
                
                # Create scan_results table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        tool_name TEXT NOT NULL,
                        target TEXT NOT NULL,
                        parameters TEXT,
                        start_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        end_time TIMESTAMP,
                        status TEXT,
                        output TEXT,
                        error TEXT,
                        devices_found INTEGER DEFAULT 0,
                        ports_found INTEGER DEFAULT 0,
                        vulnerabilities_found INTEGER DEFAULT 0
                    )
                """)
                
                # Create traceroute table
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS traceroutes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        hop_number INTEGER NOT NULL,
                        ip_address TEXT NOT NULL,
                        rtt REAL,
                        discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (device_id) REFERENCES devices(id)
                    )
                """)
                
                # Create http_info table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS http_info (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_id INTEGER,
                        title TEXT,
                        server TEXT,
                        robots_txt TEXT,
                        FOREIGN KEY(device_id) REFERENCES devices(id),
                        FOREIGN KEY(port_id) REFERENCES ports(id)
                    )
                ''')
                
                # Create smb_info table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS smb_info (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        shares TEXT,
                        users TEXT,
                        workgroup TEXT,
                        FOREIGN KEY(device_id) REFERENCES devices(id)
                    )
                ''')
                
                # Create ssl_info table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS ssl_info (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_id INTEGER,
                        subject TEXT,
                        issuer TEXT,
                        valid_from TEXT,
                        valid_to TEXT,
                        ciphers TEXT,
                        FOREIGN KEY(device_id) REFERENCES devices(id),
                        FOREIGN KEY(port_id) REFERENCES ports(id)
                    )
                ''')
                
                # Create snmp_info table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS snmp_info (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        community TEXT,
                        sysdescr TEXT,
                        FOREIGN KEY(device_id) REFERENCES devices(id)
                    )
                ''')
                
                # Create user_notes table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS user_notes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        port_id INTEGER,
                        note TEXT,
                        FOREIGN KEY(device_id) REFERENCES devices(id),
                        FOREIGN KEY(port_id) REFERENCES ports(id)
                    )
                ''')
                
                # Create wifi_keys table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS wifi_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id INTEGER,
                        bssid TEXT,
                        essid TEXT,
                        key TEXT,
                        cracked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY(device_id) REFERENCES devices(id)
                    )
                ''')
                
                # Create indexes
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_ports_device ON ports(device_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_device ON vulnerabilities(device_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_scan_tool ON scan_results(tool_name)")
                
                # Add device_type column if not exists
                try:
                    cursor.execute('ALTER TABLE devices ADD COLUMN device_type TEXT')
                except Exception:
                    pass  # Column already exists
                
                conn.commit()
                
        except Exception as e:
            logger.error(f"Failed to initialize database: {e}")
            raise DatabaseError(f"Database initialization failed: {str(e)}")
    
    def add_device(self, device_info: Dict[str, Any]) -> int:
        """
        Add or update a device in the database.
        Updates all fields if new data is provided (does not skip with None).
        """
        if 'ip_address' not in device_info:
            raise DatabaseError("IP address is required")
        conn = None
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            conn.execute('BEGIN')
            # Check if device exists
            cursor.execute(
                "SELECT id FROM devices WHERE ip_address = ?",
                (device_info['ip_address'],)
            )
            result = cursor.fetchone()
            now = datetime.now().isoformat()
            # All possible fields
            all_fields = [
                'mac_address', 'hostname', 'vendor', 'os_info', 'latency', 'status', 'notes', 'device_type'
            ]
            if result:
                # Update existing device: update all fields if new data is provided
                device_id = result[0]
                update_fields = []
                params = []
                for field in all_fields:
                    if field in device_info and device_info[field] is not None:
                        update_fields.append(f"{field} = ?")
                        params.append(device_info[field])
                update_fields.append("last_seen = ?")
                params.append(now)
                query = f"UPDATE devices SET {', '.join(update_fields)} WHERE id = ?"
                params.append(device_id)
                print(f"[DB DEBUG] Updating device {device_id} with: {params}")
                cursor.execute(query, params)
                self.device_updated.emit(device_info)
            else:
                # Insert new device
                insert_fields = ['ip_address'] + all_fields + ['first_seen', 'last_seen', 'status', 'notes']
                values = [
                    device_info['ip_address'],
                    device_info.get('mac_address'),
                    device_info.get('hostname'),
                    device_info.get('vendor'),
                    device_info.get('os_info'),
                    device_info.get('latency'),
                    device_info.get('status', 'active'),
                    device_info.get('notes'),
                    device_info.get('device_type'),
                    now,
                    now,
                    device_info.get('status', 'active'),
                    device_info.get('notes')
                ]
                placeholders = ','.join(['?' for _ in insert_fields])
                query = f"INSERT INTO devices ({', '.join(insert_fields)}) VALUES ({placeholders})"
                print(f"[DB DEBUG] Inserting device with: {values}")
                cursor.execute(query, values)
                device_id = cursor.lastrowid or 0
                self.device_added.emit(device_info)
            conn.commit()
            return device_id
        except Exception as e:
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            print(f"[DB ERROR] Failed to add/update device: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
        finally:
            if conn:
                conn.close()
    
    def add_port(self, device_id: int, port_info: Dict[str, Any]) -> int:
        """
        Add or update a port for a device.
        Updates all fields if new data is provided (does not skip with None).
        """
        if 'port_number' not in port_info or 'protocol' not in port_info or 'state' not in port_info:
            raise DatabaseError("Port number, protocol, and state are required")
        conn = None
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            conn.execute('BEGIN')
            # Check if port exists
            cursor.execute("""
                SELECT id FROM ports 
                WHERE device_id = ? AND port_number = ? AND protocol = ?
            """, (
                device_id,
                port_info['port_number'],
                port_info['protocol']
            ))
            result = cursor.fetchone()
            now = datetime.now().isoformat()
            all_fields = ['service', 'version', 'state']
            if result:
                port_id = result[0]
                update_fields = []
                params = []
                for field in all_fields:
                    if field in port_info and port_info[field] is not None:
                        update_fields.append(f"{field} = ?")
                        params.append(port_info[field])
                update_fields.append("last_seen = ?")
                params.append(now)
                query = f"UPDATE ports SET {', '.join(update_fields)} WHERE id = ?"
                params.append(port_id)
                print(f"[DB DEBUG] Updating port {port_id} with: {params}")
                cursor.execute(query, params)
            else:
                insert_fields = ['device_id', 'port_number', 'protocol', 'service', 'version', 'state', 'first_seen', 'last_seen']
                values = [
                    device_id,
                    port_info['port_number'],
                    port_info['protocol'],
                    port_info.get('service'),
                    port_info.get('version'),
                    port_info['state'],
                    now,
                    now
                ]
                placeholders = ','.join(['?' for _ in insert_fields])
                query = f"INSERT INTO ports ({', '.join(insert_fields)}) VALUES ({placeholders})"
                print(f"[DB DEBUG] Inserting port with: {values}")
                cursor.execute(query, values)
                port_id = cursor.lastrowid or 0
            conn.commit()
            return port_id
        except Exception as e:
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            print(f"[DB ERROR] Failed to add/update port: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
        finally:
            if conn:
                conn.close()
    
    def add_vulnerability(self, vuln_info: Dict[str, Any]) -> int:
        """Add or update a vulnerability. Updates all fields if new data is provided."""
        if 'device_id' not in vuln_info or 'name' not in vuln_info or 'severity' not in vuln_info:
            raise DatabaseError("Device ID, name, and severity are required")
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                # Check if vulnerability exists (by device_id, name, and cve_id if present)
                cursor.execute('''
                    SELECT id FROM vulnerabilities WHERE device_id = ? AND name = ? AND (cve_id = ? OR (? IS NULL AND cve_id IS NULL))
                ''', (vuln_info['device_id'], vuln_info['name'], vuln_info.get('cve_id'), vuln_info.get('cve_id')))
                result = cursor.fetchone()
                all_fields = ['port_id', 'service_id', 'description', 'severity', 'cve_id', 'status']
                if result:
                    vuln_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in vuln_info and vuln_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(vuln_info[field])
                    query = f"UPDATE vulnerabilities SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(vuln_id)
                    print(f"[DB DEBUG] Updating vulnerability {vuln_id} with: {params}")
                    cursor.execute(query, params)
                    return vuln_id
                else:
                    fields = ['device_id', 'port_id', 'service_id', 'name', 'description', 'severity', 'cve_id', 'status']
                    values = [
                        vuln_info['device_id'],
                        vuln_info.get('port_id'),
                        vuln_info.get('service_id'),
                        vuln_info['name'],
                        vuln_info.get('description'),
                        vuln_info['severity'],
                        vuln_info.get('cve_id'),
                        vuln_info.get('status', 'open')
                    ]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO vulnerabilities ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting vulnerability with: {values}")
                    cursor.execute(query, values)
                    return cursor.lastrowid or 0
        except Exception as e:
            print(f"[DB ERROR] Failed to add/update vulnerability: {e}")
            return 0
    
    def add_scan_result(self, tool_name: str, target: str, parameters: Dict[str, Any]) -> int:
        """
        Add a new scan result entry.
        
        Args:
            tool_name: Name of the scanning tool
            target: Target of the scan
            parameters: Scan parameters
            
        Returns:
            Scan result ID
            
        Raises:
            DatabaseError: If database operation fails
        """
        if not tool_name or not target:
            raise DatabaseError("Tool name and target are required")
            
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                now = datetime.now().isoformat()
                
                cursor.execute("""
                    INSERT INTO scan_results (
                        tool_name, target, parameters, start_time, status
                    ) VALUES (?, ?, ?, ?, ?)
                """, (
                    tool_name,
                    target,
                    json.dumps(parameters),
                    now,
                    'running'
                ))
                
                scan_id = cursor.lastrowid or 0
                conn.commit()
                return scan_id
                
        except Exception as e:
            logger.error(f"Failed to add scan result: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def update_scan_result(self, scan_id: int, output: Optional[str] = None, error: Optional[str] = None, status: str = 'completed'):
        """
        Update a scan result with output and status.
        
        Args:
            scan_id: Scan result ID
            output: Scan output
            error: Error message if any
            status: Scan status
            
        Raises:
            DatabaseError: If database operation fails
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                now = datetime.now().isoformat()
                
                cursor.execute("""
                    UPDATE scan_results SET
                        end_time = ?,
                        status = ?,
                        output = ?,
                        error = ?
                    WHERE id = ?
                """, (
                    now,
                    status,
                    output or '',
                    error or '',
                    scan_id
                ))
                
                conn.commit()
                
        except Exception as e:
            logger.error(f"Failed to update scan result: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def get_device(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """
        Get device information by IP address.
        
        Args:
            ip_address: IP address to look up
            
        Returns:
            Device information dictionary or None if not found
            
        Raises:
            DatabaseError: If database operation fails
        """
        if not ip_address:
            raise DatabaseError("IP address is required")
            
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT * FROM devices WHERE ip_address = ?
                """, (ip_address,))
                
                row = cursor.fetchone()
                if row:
                    return dict(row)
                return None
                
        except Exception as e:
            logger.error(f"Failed to get device: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def get_device_ports(self, device_id: int) -> List[Dict[str, Any]]:
        """
        Get all ports for a device.
        
        Args:
            device_id: Device ID
            
        Returns:
            List of port information dictionaries
            
        Raises:
            DatabaseError: If database operation fails
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT * FROM ports WHERE device_id = ?
                """, (device_id,))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get device ports: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def get_device_vulnerabilities(self, device_id: int) -> List[Dict[str, Any]]:
        """
        Get all vulnerabilities for a device.
        
        Args:
            device_id: Device ID
            
        Returns:
            List of vulnerability information dictionaries
            
        Raises:
            DatabaseError: If database operation fails
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT * FROM vulnerabilities WHERE device_id = ?
                """, (device_id,))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get device vulnerabilities: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def get_scan_results(self, tool_name: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """
        Get recent scan results.
        
        Args:
            tool_name: Optional tool name to filter by
            limit: Maximum number of results to return
            
        Returns:
            List of scan result dictionaries
            
        Raises:
            DatabaseError: If database operation fails
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                if tool_name:
                    cursor.execute("""
                        SELECT * FROM scan_results 
                        WHERE tool_name = ?
                        ORDER BY start_time DESC
                        LIMIT ?
                    """, (tool_name, limit))
                else:
                    cursor.execute("""
                        SELECT * FROM scan_results 
                        ORDER BY start_time DESC
                        LIMIT ?
                    """, (limit,))
                
                return [dict(row) for row in cursor.fetchall()]
                
        except Exception as e:
            logger.error(f"Failed to get scan results: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")
    
    def cleanup_old_data(self, days: int = 30) -> None:
        """
        Remove data older than specified number of days.
        
        Args:
            days: Number of days to keep data for
            
        Raises:
            DatabaseError: If database operation fails
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cutoff_date = (datetime.now() - timedelta(days=days)).isoformat()
                
                # Delete old scan results
                cursor.execute("""
                    DELETE FROM scan_results 
                    WHERE start_time < ?
                """, (cutoff_date,))
                
                # Delete old vulnerabilities
                cursor.execute("""
                    DELETE FROM vulnerabilities 
                    WHERE discovered_at < ?
                """, (cutoff_date,))
                
                # Delete old ports
                cursor.execute("""
                    DELETE FROM ports 
                    WHERE last_seen < ?
                """, (cutoff_date,))
                
                # Delete devices with no ports or vulnerabilities
                cursor.execute("""
                    DELETE FROM devices 
                    WHERE id NOT IN (
                        SELECT DISTINCT device_id FROM ports
                        UNION
                        SELECT DISTINCT device_id FROM vulnerabilities
                    )
                """)
                
                conn.commit()
                
        except Exception as e:
            logger.error(f"Failed to cleanup old data: {e}")
            raise DatabaseError(f"Database operation failed: {str(e)}")

    def add_service(self, device_id: int, port_id: int, service_info: dict) -> int:
        """Add or update a service with enhanced information. Updates all fields if new data is provided."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                # Check if service exists
                cursor.execute('''
                    SELECT id FROM services 
                    WHERE device_id = ? AND port_id = ? AND name = ?
                ''', (device_id, port_id, service_info['name']))
                result = cursor.fetchone()
                all_fields = ['version', 'state', 'banner']
                if result:
                    service_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in service_info and service_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(service_info[field])
                    update_fields.append("last_seen = CURRENT_TIMESTAMP")
                    query = f"UPDATE services SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(service_id)
                    print(f"[DB DEBUG] Updating service {service_id} with: {params}")
                    cursor.execute(query, params)
                    return service_id
                else:
                    fields = ['device_id', 'port_id', 'name', 'version', 'state', 'banner']
                    values = [device_id, port_id] + [service_info.get(field) for field in fields[2:]]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO services ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting service with: {values}")
                    cursor.execute(query, values)
                    service_id = cursor.lastrowid
                    if service_id is None:
                        raise DatabaseError("Failed to get service ID after insert")
                    return service_id
                conn.commit()
        except Exception as e:
            print(f"[DB ERROR] Failed to add service: {e}")
            raise

    def add_traceroute(self, device_id: int, traceroute_info: dict) -> int:
        """Add traceroute information for a device"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                fields = ['device_id', 'hop_number', 'ip_address', 'rtt']
                values = [device_id] + [traceroute_info.get(field) for field in fields[1:]]
                placeholders = ','.join(['?' for _ in fields])
                
                query = f"INSERT INTO traceroutes ({', '.join(fields)}) VALUES ({placeholders})"
                cursor.execute(query, values)
                traceroute_id = cursor.lastrowid
                if traceroute_id is None:
                    raise DatabaseError("Failed to get traceroute ID after insert")
                
                conn.commit()
                return traceroute_id
        except Exception as e:
            print(f"[DB ERROR] Failed to add traceroute: {e}")
            raise

    def add_http_info(self, device_id: int, port_id: Optional[int] = None, http_info: Optional[dict] = None) -> int:
        """Add or update HTTP info for a device/port. Updates all fields if new data is provided."""
        if not http_info:
            return 0
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                # Check if http_info exists
                cursor.execute('''
                    SELECT id FROM http_info WHERE device_id = ? AND (port_id = ? OR (? IS NULL AND port_id IS NULL))
                ''', (device_id, port_id, port_id))
                result = cursor.fetchone()
                all_fields = ['title', 'server', 'robots_txt']
                if result:
                    http_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in http_info and http_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(http_info[field])
                    query = f"UPDATE http_info SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(http_id)
                    print(f"[DB DEBUG] Updating http_info {http_id} with: {params}")
                    cursor.execute(query, params)
                    return http_id
                else:
                    fields = ['device_id', 'port_id', 'title', 'server', 'robots_txt']
                    values = [device_id, port_id, http_info.get('title'), http_info.get('server'), http_info.get('robots_txt')]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO http_info ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting http_info with: {values}")
                    cursor.execute(query, values)
                    return cursor.lastrowid or 0
        except Exception as e:
            print(f"[DB ERROR] Failed to add/update http_info: {e}")
            return 0

    def add_smb_info(self, device_id: int, smb_info: Optional[dict] = None) -> int:
        """Add or update SMB info for a device. Updates all fields if new data is provided."""
        if not smb_info:
            return 0
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id FROM smb_info WHERE device_id = ?
                ''', (device_id,))
                result = cursor.fetchone()
                all_fields = ['shares', 'users', 'workgroup']
                if result:
                    smb_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in smb_info and smb_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(smb_info[field])
                    query = f"UPDATE smb_info SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(smb_id)
                    print(f"[DB DEBUG] Updating smb_info {smb_id} with: {params}")
                    cursor.execute(query, params)
                    return smb_id
                else:
                    fields = ['device_id', 'shares', 'users', 'workgroup']
                    values = [device_id, smb_info.get('shares'), smb_info.get('users'), smb_info.get('workgroup')]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO smb_info ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting smb_info with: {values}")
                    cursor.execute(query, values)
                    return cursor.lastrowid or 0
        except Exception as e:
            print(f"[DB ERROR] Failed to add/update smb_info: {e}")
            return 0

    def add_ssl_info(self, device_id: int, port_id: Optional[int] = None, ssl_info: Optional[dict] = None) -> int:
        """Add or update SSL info for a device/port. Updates all fields if new data is provided."""
        if not ssl_info:
            return 0
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id FROM ssl_info WHERE device_id = ? AND (port_id = ? OR (? IS NULL AND port_id IS NULL))
                ''', (device_id, port_id, port_id))
                result = cursor.fetchone()
                all_fields = ['subject', 'issuer', 'valid_from', 'valid_to', 'ciphers']
                if result:
                    ssl_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in ssl_info and ssl_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(ssl_info[field])
                    query = f"UPDATE ssl_info SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(ssl_id)
                    print(f"[DB DEBUG] Updating ssl_info {ssl_id} with: {params}")
                    cursor.execute(query, params)
                    return ssl_id
                else:
                    fields = ['device_id', 'port_id', 'subject', 'issuer', 'valid_from', 'valid_to', 'ciphers']
                    values = [device_id, port_id, ssl_info.get('subject'), ssl_info.get('issuer'), ssl_info.get('valid_from'), ssl_info.get('valid_to'), ssl_info.get('ciphers')]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO ssl_info ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting ssl_info with: {values}")
                    cursor.execute(query, values)
                    return cursor.lastrowid or 0
        except Exception as e:
            print(f"[DB ERROR] Failed to add/update ssl_info: {e}")
            return 0

    def add_snmp_info(self, device_id: int, snmp_info: Optional[dict] = None) -> int:
        """Add or update SNMP info for a device. Updates all fields if new data is provided."""
        if not snmp_info:
            return 0
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id FROM snmp_info WHERE device_id = ?
                ''', (device_id,))
                result = cursor.fetchone()
                all_fields = ['community', 'sysdescr']
                if result:
                    snmp_id = result[0]
                    update_fields = []
                    params = []
                    for field in all_fields:
                        if field in snmp_info and snmp_info[field] is not None:
                            update_fields.append(f"{field} = ?")
                            params.append(snmp_info[field])
                    query = f"UPDATE snmp_info SET {', '.join(update_fields)} WHERE id = ?"
                    params.append(snmp_id)
                    print(f"[DB DEBUG] Updating snmp_info {snmp_id} with: {params}")
                    cursor.execute(query, params)
                    return snmp_id
                else:
                    fields = ['device_id', 'community', 'sysdescr']
                    values = [device_id, snmp_info.get('community'), snmp_info.get('sysdescr')]
                    placeholders = ','.join(['?' for _ in fields])
                    query = f"INSERT INTO snmp_info ({', '.join(fields)}) VALUES ({placeholders})"
                    print(f"[DB DEBUG] Inserting snmp_info with: {values}")
                    cursor.execute(query, values)
                    return cursor.lastrowid or 0
        except Exception as e:
            print(f"[DB ERROR] Failed to add/update snmp_info: {e}")
            return 0

    def find_devices_with_port(self, port_number: int) -> list:
        """Find all devices with a specific port open."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT d.* FROM devices d
                    JOIN ports p ON d.id = p.device_id
                    WHERE p.port_number = ? AND p.state = 'open'
                ''', (port_number,))
                return [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] find_devices_with_port: {e}")
            return []

    def find_devices_by_os(self, os_pattern: str) -> list:
        """Search devices by operating system (LIKE match)."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM devices WHERE os_info LIKE ?
                ''', (f"%{os_pattern}%",))
                return [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] find_devices_by_os: {e}")
            return []

    def find_devices_by_service(self, service_name: str) -> list:
        """Find devices running a specific service."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT DISTINCT d.* FROM devices d
                    JOIN ports p ON d.id = p.device_id
                    WHERE p.service LIKE ?
                ''', (f"%{service_name}%",))
                return [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] find_devices_by_service: {e}")
            return []

    def get_vulnerabilities_by_severity(self) -> dict:
        """Get vulnerabilities grouped by severity."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT severity, COUNT(*) FROM vulnerabilities GROUP BY severity
                ''')
                return {row[0]: row[1] for row in cursor.fetchall()}
        except Exception as e:
            print(f"[DB ERROR] get_vulnerabilities_by_severity: {e}")
            return {}

    def get_scan_history(self, days: int = 30) -> list:
        """Get recent scan activity within the last N days."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT * FROM scan_results
                    WHERE start_time >= datetime('now', ?)
                    ORDER BY start_time DESC
                ''', (f'-{days} days',))
                return [dict(zip([col[0] for col in cursor.description], row)) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] get_scan_history: {e}")
            return []

    def export_devices_to_csv(self, filename: str) -> bool:
        """Export all device data to a CSV file."""
        import csv
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM devices')
                rows = cursor.fetchall()
                headers = [col[0] for col in cursor.description]
                with open(filename, 'w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(headers)
                    writer.writerows(rows)
            return True
        except Exception as e:
            print(f"[DB ERROR] export_devices_to_csv: {e}")
            return False

    def generate_network_summary(self) -> dict:
        """Get statistics: total devices, top ports, etc."""
        summary = {}
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                # Total devices
                cursor.execute('SELECT COUNT(*) FROM devices')
                summary['total_devices'] = cursor.fetchone()[0]
                # Top open ports
                cursor.execute('''
                    SELECT port_number, protocol, COUNT(*) as count
                    FROM ports WHERE state = 'open'
                    GROUP BY port_number, protocol
                    ORDER BY count DESC LIMIT 10
                ''')
                summary['top_ports'] = [
                    {'port': row[0], 'protocol': row[1], 'count': row[2]}
                    for row in cursor.fetchall()
                ]
                # Top services
                cursor.execute('''
                    SELECT service, COUNT(*) as count
                    FROM ports WHERE state = 'open' AND service IS NOT NULL
                    GROUP BY service
                    ORDER BY count DESC LIMIT 10
                ''')
                summary['top_services'] = [
                    {'service': row[0], 'count': row[1]}
                    for row in cursor.fetchall()
                ]
                # Vulnerability count
                cursor.execute('SELECT COUNT(*) FROM vulnerabilities')
                summary['total_vulnerabilities'] = cursor.fetchone()[0]
            return summary
        except Exception as e:
            print(f"[DB ERROR] generate_network_summary: {e}")
            return summary

    def get_all_devices(self) -> list:
        """Return all devices as a list of dicts."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM devices")
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] get_all_devices: {e}")
            return []

    def add_wifi_key(self, wifi_key_info: Dict[str, Any]) -> int:
        """Add a cracked WiFi key to the wifi_keys table."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO wifi_keys (device_id, bssid, essid, key, cracked_at)
                    VALUES (?, ?, ?, ?, ?)
                ''', (
                    wifi_key_info.get('device_id'),
                    wifi_key_info.get('bssid'),
                    wifi_key_info.get('essid'),
                    wifi_key_info.get('key'),
                    wifi_key_info.get('cracked_at', datetime.now().isoformat())
                ))
                conn.commit()
                if cursor.lastrowid is None:
                    raise DatabaseError("Failed to add wifi key: No row ID returned.")
                return cursor.lastrowid
        except Exception as e:
            logger.error(f"Failed to add wifi key: {e}")
            raise DatabaseError(f"Failed to add wifi key: {e}")

    def get_wifi_keys(self, device_id: Optional[int] = None) -> List[Dict[str, Any]]:
        """Retrieve cracked WiFi keys, optionally filtered by device_id."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                if device_id is not None:
                    cursor.execute('''
                        SELECT id, device_id, bssid, essid, key, cracked_at FROM wifi_keys WHERE device_id = ?
                    ''', (device_id,))
                else:
                    cursor.execute('''
                        SELECT id, device_id, bssid, essid, key, cracked_at FROM wifi_keys
                    ''')
                rows = cursor.fetchall()
                keys = ['id', 'device_id', 'bssid', 'essid', 'key', 'cracked_at']
                return [dict(zip(keys, row)) for row in rows]
        except Exception as e:
            logger.error(f"Failed to get wifi keys: {e}")
            raise DatabaseError(f"Failed to get wifi keys: {e}") 