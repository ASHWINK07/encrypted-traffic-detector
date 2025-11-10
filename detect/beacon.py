import numpy as np

def beacon_score(timestamps):
    if len(timestamps) < 5:
        return 0
    iat = np.diff(np.sort(np.array(timestamps)))
    mu, sd = np.mean(iat), np.std(iat)
    jitter = sd / (mu + 1e-9)
    # simple heuristic
    return max(0, (1 - min(jitter, 1.0)))

def detect_beacon(flow_df, threshold=0.7):
    alerts = []
    for _, row in flow_df.iterrows():
        if row['jitter'] < (1 - threshold):
            alerts.append(f"Beaconing detected {row['src_ip']} -> {row['dst_ip']} | jitter={row['jitter']:.2f}")
    return alerts
