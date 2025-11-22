import os
import pandas as pd

from utils.capture import pcap_to_csv
from features.flows import extract_flows  # you already have this

DATASET_OUT = "ml/ustc_dataset.csv"
DATA_ROOT = "data/USTC-TFC2016"


def find_pcaps(root_dir: str):
    """Recursively find all .pcap files under root_dir."""
    pcaps = []
    for r, _, files in os.walk(root_dir):
        for f in files:
            if f.endswith(".pcap"):
                pcaps.append(os.path.join(r, f))
    return sorted(pcaps)


def process_pcap(pcap_path: str, label: int):
    """
    Run tshark → pandas → flow extraction for a single PCAP.
    Returns a flow-level DataFrame with a 'label' column, or None.
    """
    tmp_csv = "out/tmp_ustc.csv"

    ok = pcap_to_csv(pcap_path, tmp_csv)
    if not ok:
        return None

    try:
        df = pd.read_csv(tmp_csv, engine="python", on_bad_lines="skip")
    except Exception as e:
        print(f"[WARN] Failed to read CSV for {pcap_path}: {e}")
        return None

    if df.empty:
        print(f"[WARN] Empty DataFrame for {pcap_path}")
        return None

    # Normalize column names to what your feature code expects
    df = df.rename(columns={
        "frame.time_epoch": "timestamp",
        "ip.src": "src_ip",
        "ip.dst": "dst_ip",
        "ip.proto": "protocol",
        "tcp.srcport": "src_port",
        "tcp.dstport": "dst_port",
        "dns.qry.name": "dns_query",
        "tls.handshake.extensions_server_name": "tls_sni",
        "tls.handshake.ciphersuite": "tls_cipher",
    })

    # Basic cleaning
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_numeric(df["timestamp"], errors="coerce")
    if "protocol" in df.columns:
        df["protocol"] = df["protocol"].astype(str)

    # Drop rows with no src/dst
    df = df.dropna(subset=["src_ip", "dst_ip", "timestamp"])

    if df.empty:
        print(f"[WARN] No valid rows after cleaning for {pcap_path}")
        return None

    # Extract flow-level features
    flows = extract_flows(df)
    if flows is None or flows.empty:
        print(f"[WARN] No flows extracted from {pcap_path}")
        return None

    flows["label"] = label  # 0 = benign, 1 = malware
    flows["source_pcap"] = os.path.basename(pcap_path)
    return flows


def main():
    benign_dir = os.path.join(DATA_ROOT, "Benign")
    malware_dir = os.path.join(DATA_ROOT, "Malware")

    benign_pcaps = find_pcaps(benign_dir)
    malware_pcaps = find_pcaps(malware_dir)

    print(f"[INFO] Benign PCAPs: {len(benign_pcaps)}")
    print(f"[INFO] Malware PCAPs: {len(malware_pcaps)}")

    rows = []

    # 0 = benign
    for pcap in benign_pcaps:
        print(f"[BENIGN] {pcap}")
        flows = process_pcap(pcap, label=0)
        if flows is not None:
            rows.append(flows)

    # 1 = malware
    for pcap in malware_pcaps:
        print(f"[MALWARE] {pcap}")
        flows = process_pcap(pcap, label=1)
        if flows is not None:
            rows.append(flows)

    if not rows:
        print("[ERROR] No flow data collected! Nothing to save.")
        return

    dataset = pd.concat(rows, ignore_index=True)
    os.makedirs("ml", exist_ok=True)
    dataset.to_csv(DATASET_OUT, index=False)

    print(f"[SUCCESS] Saved dataset to {DATASET_OUT}")
    print(f"[INFO] Shape: {dataset.shape}")


if __name__ == "__main__":
    main()
