import pandas as pd
import numpy as np
import math
from collections import Counter

def shannon_entropy(s):
    if not s: return 0
    c = Counter(s)
    n = len(s)
    return -sum((cnt/n) * math.log2(cnt/n) for cnt in c.values())

def extract_dns_features(dns_df):
    features = []
    for domain, group in dns_df.groupby('dns_query'):
        labels = [x.split('.')[0] for x in group['dns.qry.name'] if isinstance(x, str)]
        entropies = [shannon_entropy(l) for l in labels]
        feat = {
            'domain': domain,
            'avg_entropy': np.mean(entropies) if entropies else 0,
            'unique_subdomains': len(set(labels)),
            'count': len(group)
        }
        features.append(feat)
    return pd.DataFrame(features)
