from scapy.all import sniff, IP
from app.features import extract_features, get_packet_info
from app.model import predict
from db.database import save_alert

stats = {'total': 0, 'attacks': 0, 'normal': 0}
running = False

def process_packet(packet):
    global stats
    try:
        if IP not in packet:
            return
        features = extract_features(packet)
        result = predict(features)
        info = get_packet_info(packet)
        stats['total'] += 1
        print(f"[PKT] {info['src_ip']} -> {info['dst_ip']} | {info['protocol']} | {result['label']}")

        if result['is_attack']:
            stats['attacks'] += 1
            save_alert({
                'src_ip': info['src_ip'],
                'dst_ip': info['dst_ip'],
                'protocol': info['protocol'],
                'src_port': info['src_port'],
                'dst_port': info['dst_port'],
                'label': result['label'],
                'confidence': result['confidence'],
                'packet_size': info['size'],
            })
            print(f"[ALERT] Attack from {info['src_ip']} | Confidence: {result['confidence']}%")
        else:
            stats['normal'] += 1

    except Exception as e:
        pass

def start_capture(interface=None):
    global running
    running = True
    iface = "\\Device\\NPF_{581ED363-3DFF-49C2-BC79-A5C4BB005924}"
    print(f"[*] Capture started on {iface}...")
    sniff(
        iface=iface,
        prn=process_packet,
        store=False,
        stop_filter=lambda p: not running
    )

def stop_capture():
    global running
    running = False

def get_live_stats():
    return stats