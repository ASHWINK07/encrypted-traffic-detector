def detect_dns_tunnel(dns_features):
    alerts = []
    for _, row in dns_features.iterrows():
        if row['avg_entropy'] > 3.5 and row['unique_subdomains'] > 50:
            alerts.append(f"Possible DNS tunneling domain={row['domain']} entropy={row['avg_entropy']:.2f}")
    return alerts
