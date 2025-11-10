import pyshark
import pandas as pd
import sys

def parse_pcap(pcap_path):
    cap = pyshark.FileCapture(pcap_path, display_filter="ip")
    data = []
    for pkt in cap:
        try:
            row = {
                "timestamp": pkt.sniff_time,
                "src_ip": pkt.ip.src,
                "dst_ip": pkt.ip.dst,
                "protocol": pkt.highest_layer,
                "length": pkt.length
            }
            data.append(row)
        except AttributeError:
            continue
    cap.close()
    df = pd.DataFrame(data)
    print(df.head())
    return df

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/parse_pcap.py data/sample.pcap")
        sys.exit(1)
    parse_pcap(sys.argv[1])
