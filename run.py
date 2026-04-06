from db.database import init_db
from app.dashboard import app

if __name__ == '__main__':
    print("[*] Initializing database...")
    init_db()
    print("[*] NIDS Dashboard running at http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)