import pandas as pd
import numpy as np

def extract_flows(df):
    grouped = df.groupby(['src_ip', 'dst_ip', 'protocol'])
    features = []

    for (src, dst, proto), group in grouped:
        times = group['timestamp'].astype('int64') / 1e9
        iats = np.diff(np.sort(times)) if len(times) > 1 else [0]
        feat = {
            'src_ip': src,
            'dst_ip': dst,
            'protocol': proto,
            'flow_count': len(group),
            'mean_iat': np.mean(iats),
            'std_iat': np.std(iats),
            'jitter': np.std(iats) / (np.mean(iats) + 1e-9)
        }
        features.append(feat)
    return pd.DataFrame(features)
