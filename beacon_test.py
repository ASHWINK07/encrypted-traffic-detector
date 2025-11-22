# beacon_test.py
import requests, time
URL = "http://example.com"
while True:
    try:
        requests.get(URL)
        print("Beacon sent.")
        time.sleep(5)  # every 5 sec = consistent beacon
    except KeyboardInterrupt:
        break
