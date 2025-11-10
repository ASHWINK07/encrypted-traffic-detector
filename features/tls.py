import pandas as pd

def extract_tls_features(tls_df):
    # Handle missing columns safely
    if 'tls_cipher' not in tls_df.columns:
        print("[WARN] TLS column tls_cipher not found. Returning empty DataFrame.")
        return pd.DataFrame()

    tls_df['cipher_count'] = tls_df['tls_cipher'].apply(
        lambda x: len(str(x).split(',')) if pd.notna(x) else 0
    )
    tls_df['sni_length'] = tls_df['tls_sni'].apply(
        lambda x: len(str(x)) if pd.notna(x) else 0
    )
    return tls_df[['src_ip', 'dst_ip', 'cipher_count', 'sni_length']]
