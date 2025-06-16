import os
import tempfile
from database_manager import DatabaseManager, DatabaseError

def test_add_and_get_device():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        db_path = tf.name
    db = DatabaseManager(db_path=db_path)
    device_info = {
        'ip_address': '192.168.1.100',
        'hostname': 'testhost',
        'os_info': 'Linux',
        'status': 'active',
        'notes': 'Unit test device'
    }
    device_id = db.add_device(device_info)
    assert isinstance(device_id, int)
    device = db.get_device('192.168.1.100')
    assert device is not None
    assert device['hostname'] == 'testhost'
    os.remove(db_path)

def test_add_and_get_port():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        db_path = tf.name
    db = DatabaseManager(db_path=db_path)
    device_info = {
        'ip_address': '192.168.1.101',
        'hostname': 'testhost2',
        'os_info': 'Linux',
        'status': 'active',
        'notes': 'Unit test device 2'
    }
    device_id = db.add_device(device_info)
    port_info = {
        'port_number': 22,
        'protocol': 'tcp',
        'service': 'ssh',
        'state': 'open'
    }
    port_id = db.add_port(device_id, port_info)
    assert isinstance(port_id, int)
    ports = db.get_device_ports(device_id)
    assert any(p['port_number'] == 22 and p['protocol'] == 'tcp' for p in ports)
    os.remove(db_path) 