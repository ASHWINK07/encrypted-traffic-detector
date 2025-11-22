# Encrypted Traffic Detector — Technical Summary

This project implements a practical and lightweight **encrypted traffic detection system** capable of identifying malicious behavior from TLS/HTTPS/DNS metadata **without decrypting any traffic**. It is designed for academic demonstrations, security research, and real-time monitoring on resource-constrained environments like laptops.

---

## 1. Introduction

Modern malware families and advanced persistent threats increasingly rely on **encrypted channels** (TLS, HTTPS, DNS-over-HTTPS, DNS tunneling) to hide their command-and-control activity. Traditional deep packet inspection is ineffective here because payloads are unreadable.

This project solves that challenge by analyzing **metadata, flow behavior, and statistical patterns** extracted from network traffic. It does not decrypt packets; instead, it learns the difference between normal and malicious encrypted communication using:

- Flow-level statistical features  
- TLS handshake metadata  
- DNS query patterns  
- Timing and frequency signals (beaconing)

The system supports both **offline detection** (PCAP scanning) and **real-time detection** (live network monitoring).

---

# 2. Architecture Overview

        ┌───────────────────────────┐
        │   Live Network Interface   │
        │           (Wi-Fi)          │
        └───────────────┬───────────┘
                        │
                        ▼
                Packet Capture
                    PyShark
                        │
                        ▼
            Metadata Extraction Layer
           (timestamp/IP/ports/TLS/DNS)
                        │
                        ▼
            Flow Feature Computation
            (counts, duration, timing)
                        │
                        ▼
             ML Model Inference
         RandomForest (USTC-trained)
                        │
                        ▼
                     Alerts

The modular design ensures the detector works with any metadata source, any packet capture engine, and any ML model.

---

# 3. Feature Extraction Pipeline

The core of the system is the **flow-feature extraction** module. Each captured packet is normalized into fields:

- `timestamp`  
- `src_ip`, `dst_ip`  
- `src_port`, `dst_port`  
- `protocol`  
- `dns_query`  
- `tls_sni`  
- `tls_cipher`

Packets are then grouped into **flows** using:


For each flow, the following features are computed:

### Flow-Level Numerical Features

| Feature | Description |
|--------|-------------|
| packet_count | Number of packets in the flow |
| byte_count | Total size of packet lengths |
| duration | Last timestamp – first timestamp |
| mean_interarrival | Avg time gap between packets |
| std_interarrival | Variance of packet timing |
| byte_entropy | Shannon entropy of packet lengths |

These features are selected because they remain valid even when traffic is encrypted.

---

# 4. Dataset Construction (USTC-TFC2016)

A custom dataset builder script processes thousands of PCAP files from:


The script:

1. Recursively finds every `.pcap` file  
2. Extracts metadata (using TShark)  
3. Computes flow features  
4. Assigns labels:  
   - `0` → benign  
   - `1` → malware  
5. Saves the result to:


The final dataset contains nearly **600,000 flow samples**, enough to train a robust model for encrypted traffic classification.

---

# 5. Machine Learning Model

The model is a **RandomForestClassifier**, chosen because it:

- Handles noisy/imbalanced traffic  
- Works well with small numeric feature sets  
- Requires no heavy hardware  
- Provides stable results without overfitting

Training uses:


This ensures real-time detection uses the correct feature order.

---

# 6. Offline Detection (detect.py)

Offline mode scans PCAP dumps and reports:

- **Beaconing** (periodic callbacks)  
- **DNS anomalies**  
- **TLS handshake anomalies**  
- **ML-based malicious flow classification**

Useful for analyzing threat captures or validating a dataset.

---

# 7. Real-Time Detection (detect_realtime.py)

Real-time detection uses:

- PyShark live capture  
- Flow batching  
- Numeric feature extraction  
- Strict feature alignment with the trained model  
- Prediction every few seconds

The detector prints alerts such as:

[ALERT] Malicious flow detected: 192.168.x.x → 18.203.x.x