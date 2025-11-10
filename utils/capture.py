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

def pcap_to_csv(pcap_path: str, out_csv: str = "out/tshark.csv"):
    """Run tshark to extract metadata fields into a CSV file."""
    os.makedirs(os.path.dirname(out_csv), exist_ok=True)
    cmd = [
        "tshark", "-r", pcap_path,
        "-T", "fields",
        "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "ip.proto",
        "-e", "tcp.srcport", "-e", "tcp.dstport",
        "-e", "dns.qry.name", "-e", "dns.flags.rcode",
        "-e", "tls.handshake.extensions_server_name", "-e", "tls.handshake.ciphersuite",
        "-E", "header=y", "-E", "separator=,", "-E", "quote=d"
    ]
    print(f"[INFO] Running tshark to generate {out_csv} ...")
    subprocess.run(cmd, check=True)
    print("[INFO] CSV generation complete.")
