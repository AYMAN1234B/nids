from scapy.all import IP, TCP, UDP, ICMP

def extract_features(packet):
    """Extract features matching CICIDS2017 feature names."""
    features = {}

    # Defaults — all 102 features default to 0
    feature_names = [
        'Dst Port', 'Protocol', 'Flow Duration', 'Total Fwd Packet',
        'Total Bwd packets', 'Total Length of Fwd Packet',
        'Total Length of Bwd Packet', 'Fwd Packet Length Max',
        'Fwd Packet Length Min', 'Fwd Packet Length Mean',
        'Fwd Packet Length Std', 'Bwd Packet Length Max',
        'Bwd Packet Length Min', 'Bwd Packet Length Mean',
        'Bwd Packet Length Std', 'Flow Bytes/s', 'Flow Packets/s',
        'Flow IAT Mean', 'Flow IAT Std', 'Flow IAT Max', 'Flow IAT Min',
        'Fwd IAT Total', 'Fwd IAT Mean', 'Fwd IAT Std', 'Fwd IAT Max',
        'Fwd IAT Min', 'Bwd IAT Total', 'Bwd IAT Mean', 'Bwd IAT Std',
        'Bwd IAT Max', 'Bwd IAT Min', 'Fwd PSH Flags', 'Bwd PSH Flags',
        'Fwd URG Flags', 'Bwd URG Flags', 'Fwd Header Length',
        'Bwd Header Length', 'Fwd Packets/s', 'Bwd Packets/s',
        'Packet Length Min', 'Packet Length Max', 'Packet Length Mean',
        'Packet Length Std', 'Packet Length Variance', 'FIN Flag Count',
        'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
        'ACK Flag Count', 'URG Flag Count', 'CWE Flag Count',
        'ECE Flag Count', 'Down/Up Ratio', 'Average Packet Size',
        'Fwd Segment Size Avg', 'Bwd Segment Size Avg',
        'Fwd Bytes/Bulk Avg', 'Fwd Packet/Bulk Avg',
        'Fwd Bulk Rate Avg', 'Bwd Bytes/Bulk Avg',
        'Bwd Packet/Bulk Avg', 'Bwd Bulk Rate Avg',
        'Subflow Fwd Packets', 'Subflow Fwd Bytes',
        'Subflow Bwd Packets', 'Subflow Bwd Bytes',
        'FWD Init Win Bytes', 'Bwd Init Win Bytes',
        'Fwd Act Data Pkts', 'Fwd Seg Size Min',
        'Active Mean', 'Active Std', 'Active Max', 'Active Min',
        'Idle Mean', 'Idle Std', 'Idle Max', 'Idle Min',
    ]
    for f in feature_names:
        features[f] = 0

    if IP in packet:
        pkt_len = len(packet)
        features['Total Length of Fwd Packet'] = pkt_len
        features['Packet Length Max'] = pkt_len
        features['Packet Length Min'] = pkt_len
        features['Packet Length Mean'] = pkt_len
        features['Average Packet Size'] = pkt_len
        features['Total Fwd Packet'] = 1

        if TCP in packet:
            features['Protocol'] = 6
            features['Dst Port'] = packet[TCP].dport
            features['Fwd Header Length'] = packet[TCP].dataofs * 4
            flags = packet[TCP].flags
            features['SYN Flag Count'] = 1 if 'S' in str(flags) else 0
            features['ACK Flag Count'] = 1 if 'A' in str(flags) else 0
            features['FIN Flag Count'] = 1 if 'F' in str(flags) else 0
            features['RST Flag Count'] = 1 if 'R' in str(flags) else 0
            features['PSH Flag Count'] = 1 if 'P' in str(flags) else 0
            features['URG Flag Count'] = 1 if 'U' in str(flags) else 0
            features['FWD Init Win Bytes'] = packet[TCP].window
            features['Fwd URG Flags'] = 1 if 'U' in str(flags) else 0
            features['Fwd PSH Flags'] = 1 if 'P' in str(flags) else 0

        elif UDP in packet:
            features['Protocol'] = 17
            features['Dst Port'] = packet[UDP].dport

        elif ICMP in packet:
            features['Protocol'] = 1

    return features

def get_packet_info(packet):
    info = {
        'src_ip': 'unknown',
        'dst_ip': 'unknown',
        'protocol': 'unknown',
        'src_port': 0,
        'dst_port': 0,
        'size': len(packet),
    }
    if IP in packet:
        info['src_ip'] = packet[IP].src
        info['dst_ip'] = packet[IP].dst
        if TCP in packet:
            info['protocol'] = 'TCP'
            info['src_port'] = packet[TCP].sport
            info['dst_port'] = packet[TCP].dport
        elif UDP in packet:
            info['protocol'] = 'UDP'
            info['src_port'] = packet[UDP].sport
            info['dst_port'] = packet[UDP].dport
        elif ICMP in packet:
            info['protocol'] = 'ICMP'
    return info