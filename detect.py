import pandas as pd
from features.flows import extract_flows
from features.dns import extract_dns_features
from features.tls import extract_tls_features
from detect.beacon import detect_beacon
from detect.dns_tunnel import detect_dns_tunnel
from detect.tls_anomaly import detect_tls_anomaly

def main():
    # Read sample CSV from tshark
    df =  pd.read_csv("out/tshark.csv", on_bad_lines='skip', engine='python')

# Normalize column names
    df = df.rename(columns={
        "frame.time_epoch": "timestamp",
        "ip.src": "src_ip",
        "ip.dst": "dst_ip",
        "ip.proto": "protocol",
        "tcp.srcport": "src_port",
        "tcp.dstport": "dst_port",
        "dns.qry.name": "dns_query",
        "tls.handshake.extensions_server_name": "tls_sni",
        "tls.handshake.ciphersuite": "tls_cipher"
    })
    df['protocol'] = df['protocol'].astype(str)


    print("[INFO] Columns:", df.columns.tolist())

    flow_feats = extract_flows(df)
    dns_feats = extract_dns_features(df[df['protocol'] == 'DNS'])
    tls_feats = extract_tls_features(df[df['protocol'].str.contains('TLS|SSL', na=False)])

    alerts = []
    alerts += detect_beacon(flow_feats)
    alerts += detect_dns_tunnel(dns_feats)
    alerts += detect_tls_anomaly(tls_feats)

    for a in alerts:
        print("[ALERT]", a)

if __name__ == "__main__":
    main()
