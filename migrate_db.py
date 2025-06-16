import sqlite3

def add_column_if_missing(conn, table, column, coltype):
    cursor = conn.cursor()
    cursor.execute(f"PRAGMA table_info({table})")
    columns = [row[1] for row in cursor.fetchall()]
    if column not in columns:
        print(f"Adding column {column} to {table}")
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {coltype}")

def migrate_database(db_path):
    conn = sqlite3.connect(db_path)
    try:
        # Add missing columns to devices table
        add_column_if_missing(conn, "devices", "mac_address", "TEXT")
        add_column_if_missing(conn, "devices", "vendor", "TEXT")
        add_column_if_missing(conn, "devices", "os_info", "TEXT")
        add_column_if_missing(conn, "devices", "device_type", "TEXT")
        add_column_if_missing(conn, "devices", "latency", "REAL")
        add_column_if_missing(conn, "devices", "status", "TEXT")
        add_column_if_missing(conn, "devices", "notes", "TEXT")
        # You can add more columns as needed

        conn.commit()

        # Print final schema for verification
        print("\nFinal devices table schema:")
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(devices)")
        for row in cursor.fetchall():
            print(row)
    finally:
        conn.close()

if __name__ == "__main__":
    db_path = input("Enter path to your database file: ").strip()
    migrate_database(db_path)
