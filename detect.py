import argparse, os
from utils.capture import pcap_to_csv, live_capture
from features.flows import extract_flows
from features.dns import extract_dns_features
from features.tls import extract_tls_features
from detect.beacon import detect_beacon
from detect.dns_tunnel import detect_dns_tunnel
from detect.tls_anomaly import detect_tls_anomaly
import pandas as pd
import joblib
model = joblib.load("ml/model.joblib")

def ml_predict(flow_row):
    features = flow_row.drop(labels=["src_ip", "dst_ip"])
    pred = model.predict([features])[0]
    prob = model.predict_proba([features])[0].max()
    return pred, prob


def analyze_csv(csv_path):
    df = pd.read_csv(csv_path, on_bad_lines='skip', engine='python')
    df = df.rename(columns={
        "frame.time_epoch": "timestamp",
        "ip.src": "src_ip", "ip.dst": "dst_ip", "ip.proto": "protocol",
        "tcp.srcport": "src_port", "tcp.dstport": "dst_port",
        "dns.qry.name": "dns_query",
        "tls.handshake.extensions_server_name": "tls_sni",
        "tls.handshake.ciphersuite": "tls_cipher"
    })
    df['protocol'] = df['protocol'].astype(str)

    flow_feats = extract_flows(df)
    dns_feats = extract_dns_features(df[df['protocol'] == 'DNS'])
    tls_feats = extract_tls_features(df[df['protocol'].str.contains('TLS|SSL', na=False)])

    alerts = []
    alerts += detect_beacon(flow_feats)
    alerts += detect_dns_tunnel(dns_feats)
    alerts += detect_tls_anomaly(tls_feats)
    for a in alerts:
        print("[ALERT]", a)

def main():
    ap = argparse.ArgumentParser(description="Encrypted Traffic Detector")
    ap.add_argument("--pcap", help="Path to pcap file for offline analysis")
    ap.add_argument("--iface", help="Network interface for live analysis")
    args = ap.parse_args()

    if args.pcap:
        pcap_to_csv(args.pcap)
        analyze_csv("out/tshark.csv")

    elif args.iface:
        print(f"[INFO] Starting live capture on {args.iface}")
        for pkt in live_capture(args.iface):
            print(f"{pkt['src_ip']} -> {pkt['dst_ip']} | {pkt['protocol']} | {pkt['length']} bytes")
            # Here we can feed pkt into incremental flow analysis later

    else:
        print("Usage: python detect.py --pcap <file> OR --iface <interface>")

if __name__ == "__main__":
    main()
