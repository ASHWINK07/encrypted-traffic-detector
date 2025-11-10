def detect_tls_anomaly(tls_df):
    alerts = []
    for _, row in tls_df.iterrows():
        if row['cipher_count'] > 100 or row['sni_length'] > 50:
            alerts.append(f"TLS anomaly {row['ip.src']}->{row['ip.dst']} (cipher_count={row['cipher_count']})")
    return alerts
