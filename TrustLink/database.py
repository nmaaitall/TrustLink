"""
Database Operations
Handles SQLite database for storing scan results
"""

import sqlite3
from datetime import datetime
from config import Config


def init_db():
    """Initialize database and create tables"""
    conn = sqlite3.connect(Config.DATABASE_PATH)
    cursor = conn.cursor()

    # Create url_scans table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS url_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            status TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            details TEXT
        )
    ''')

    conn.commit()
    conn.close()
    print("Database initialized successfully")


def save_scan(url, status, details=""):
    """
    Save scan result to database

    Args:
        url: URL that was scanned
        status: Scan status (safe/unsafe)
        details: Additional scan details (JSON string)
    """
    conn = sqlite3.connect(Config.DATABASE_PATH)
    cursor = conn.cursor()

    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute('''
        INSERT INTO url_scans (url, status, scan_date, details)
        VALUES (?, ?, ?, ?)
    ''', (url, status, scan_date, details))

    conn.commit()
    conn.close()


def get_all_scans():
    """
    Retrieve all scans from database

    Returns:
        list: List of scan records (tuples)
    """
    conn = sqlite3.connect(Config.DATABASE_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        SELECT id, url, status, scan_date, details
        FROM url_scans
        ORDER BY scan_date DESC
    ''')

    scans = cursor.fetchall()
    conn.close()

    return scans


def get_scan_by_id(scan_id):
    """
    Retrieve specific scan by ID

    Args:
        scan_id: Scan record ID

    Returns:
        tuple: Scan record or None
    """
    conn = sqlite3.connect(Config.DATABASE_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        SELECT id, url, status, scan_date, details
        FROM url_scans
        WHERE id = ?
    ''', (scan_id,))

    scan = cursor.fetchone()
    conn.close()

    return scan