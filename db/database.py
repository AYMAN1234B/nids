import sqlite3
import os

DB_PATH = 'db/alerts.db'

def init_db():
    os.makedirs('db', exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            src_port INTEGER,
            dst_port INTEGER,
            label TEXT,
            confidence REAL,
            packet_size INTEGER
        )
    ''')
    conn.commit()
    conn.close()

def save_alert(alert: dict):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        INSERT INTO alerts
        (src_ip, dst_ip, protocol, src_port, dst_port,
         label, confidence, packet_size)
        VALUES (?,?,?,?,?,?,?,?)
    ''', (
        alert['src_ip'], alert['dst_ip'],
        alert['protocol'], alert['src_port'],
        alert['dst_port'], alert['label'],
        alert['confidence'], alert['packet_size']
    ))
    conn.commit()
    conn.close()

def get_recent_alerts(limit=50):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        'SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?',
        (limit,)
    )
    rows = c.fetchall()
    conn.close()
    return rows

def get_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*) FROM alerts')
    total = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM alerts WHERE label='ATTACK'")
    attacks = c.fetchone()[0]
    c.execute('''
        SELECT src_ip, COUNT(*) as cnt FROM alerts
        WHERE label="ATTACK"
        GROUP BY src_ip
        ORDER BY cnt DESC LIMIT 5
    ''')
    top_attackers = c.fetchall()
    conn.close()
    return {
        'total': total,
        'attacks': attacks,
        'normal': total - attacks,
        'top_attackers': top_attackers
    }