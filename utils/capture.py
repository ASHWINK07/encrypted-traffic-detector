import os, subprocess
import pyshark

def live_capture(interface: str):
    """Generator yielding packet summaries from a live interface."""
    cap = pyshark.LiveCapture(interface=interface, display_filter="ip")
    print(f"[INFO] Listening on {interface} ... Press Ctrl+C to stop.")
    for pkt in cap.sniff_continuously():
        try:
            yield {
                "timestamp": pkt.sniff_time.timestamp(),
                "src_ip": pkt.ip.src,
                "dst_ip": pkt.ip.dst,
                "protocol": pkt.highest_layer,
                "length": int(pkt.length)
            }
        except AttributeError:
            continue

def pcap_to_csv(pcap_path: str, out_csv: str) -> bool:
    """
    Use tshark to extract per-packet metadata into CSV.
    Compatible with macOS (no -E quote option).
    """

    os.makedirs(os.path.dirname(out_csv), exist_ok=True)

    cmd = [
        "tshark", "-r", pcap_path,
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "ip.dst", "-e", "ip.proto",
        "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "dns.qry.name",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.ciphersuite",
        "-E", "header=y",
        "-E", "separator=,",
    ]

    print(f"[INFO] Running tshark on {pcap_path}")
    with open(out_csv, "wb") as f:
        proc = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE)

    if proc.returncode != 0:
        print(f"[WARN] tshark failed on {pcap_path}: {proc.stderr.decode(errors='ignore')}")
        return False

    if os.path.getsize(out_csv) < 10:
        print(f"[WARN] CSV empty for {pcap_path}")
        return False

    print(f"[INFO] CSV written to {out_csv}")
    return True