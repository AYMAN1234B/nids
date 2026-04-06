from flask import Flask, render_template, jsonify
from db.database import init_db, get_recent_alerts, get_stats
from app.capture import start_capture, stop_capture, get_live_stats
import threading

app = Flask(
    __name__,
    template_folder='../templates',
    static_folder='../static'
)
app.config['SECRET_KEY'] = 'nids-secret'
capture_thread = None

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/alerts')
def alerts():
    rows = get_recent_alerts(50)
    return jsonify([{
        'id': r[0], 'timestamp': r[1],
        'src_ip': r[2], 'dst_ip': r[3],
        'protocol': r[4], 'src_port': r[5],
        'dst_port': r[6], 'label': r[7],
        'confidence': r[8], 'packet_size': r[9]
    } for r in rows])

@app.route('/api/stats')
def stats():
    from app.capture import get_live_stats
    db = get_stats()
    live = get_live_stats()
    total = db['total'] + live['total']
    attacks = db['attacks'] + live['attacks']
    normal = db['normal'] + live['normal']
    attack_rate = round((attacks / total * 100), 1) if total > 0 else 0
    return jsonify({
        'total': total,
        'attacks': attacks,
        'normal': normal,
        'attack_rate': attack_rate,
        'top_attackers': db['top_attackers'],
    })

@app.route('/api/start', methods=['POST'])
def start():
    global capture_thread
    if capture_thread is None or not capture_thread.is_alive():
        capture_thread = threading.Thread(
            target=start_capture, daemon=True
        )
        capture_thread.start()
        return jsonify({'status': 'started'})
    return jsonify({'status': 'already running'})

@app.route('/api/stop', methods=['POST'])
def stop():
    stop_capture()
    return jsonify({'status': 'stopped'})

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)