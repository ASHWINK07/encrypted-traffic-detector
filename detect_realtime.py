import pyshark
import pandas as pd
import joblib
import time
from features.flows import extract_flows

# Load model
MODEL_PATH = "ml/ustc_model.joblib"
bundle = joblib.load(MODEL_PATH)
model = bundle["model"]
feature_names = bundle["feature_names"]

print("[INFO] Loaded model:", MODEL_PATH)

def packet_to_row(pkt):
    """Convert pyshark packet into a row compatible with training CSV."""
    try:
        return {
            "timestamp": float(pkt.sniff_timestamp),
            "src_ip": pkt.ip.src if hasattr(pkt.ip, "src") else None,
            "dst_ip": pkt.ip.dst if hasattr(pkt.ip, "dst") else None,
            "protocol": pkt.highest_layer,

            "src_port": getattr(pkt, pkt.transport_layer.lower()).srcport
                if hasattr(pkt, pkt.transport_layer.lower()) else None,
            "dst_port": getattr(pkt, pkt.transport_layer.lower()).dstport
                if hasattr(pkt, pkt.transport_layer.lower()) else None,

            "dns_query": pkt.dns.qry_name if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name") else None,
            "tls_sni": pkt.tls.handshake_extensions_server_name
                if hasattr(pkt, "tls") and hasattr(pkt.tls, "handshake_extensions_server_name") else None,
            "tls_cipher": pkt.tls.handshake_ciphersuite
                if hasattr(pkt, "tls") and hasattr(pkt.tls, "handshake_ciphersuite") else None
        }
    except Exception:
        return None

def main():
    print("[INFO] Listening on interface: en0 (Mac WiFi)")
    cap = pyshark.LiveCapture(interface="en0")

    buffer = []

    for pkt in cap.sniff_continuously(packet_count=0):
        print("[DEBUG] Packet:", pkt.highest_layer)
        row = packet_to_row(pkt)
        if row:
            buffer.append(row)

        # Every 50 packets → classify flows
        if len(buffer) >= 50:
            df = pd.DataFrame(buffer)

            # extract flows (same as training)
            flows = extract_flows(df)

            if not flows.empty:
                X = flows.drop(columns=["src_ip", "dst_ip"], errors="ignore")
                for col in ["protocol", "dns_query", "tls_sni", "tls_cipher", "source_pcap"]:
                    if col in X.columns:
                        X = X.drop(columns=[col])

# Keep only numeric features
                X = X.select_dtypes(include=["number"])

                # X = X.fillna(0)
                X = X.reindex(columns=feature_names, fill_value=0)
                preds = model.predict(X)

                # print only predicted malware
                for idx, pred in enumerate(preds):
                    if pred == 1:
                        flow = flows.iloc[idx]
                        print("🔥 [MALWARE DETECTED] Flow:", flow.to_dict())

            buffer = []  # reset

if __name__ == "__main__":
    main()
