import urllib.request
import json
req = urllib.request.Request('http://localhost:5000/api/compare', 
    data=json.dumps({"prompt": "def login(): pass"}).encode("utf-8"), 
    headers={'Content-Type': 'application/json'})
try:
    res = urllib.request.urlopen(req)
    print(res.read().decode())
except Exception as e:
    print("Error:", e)
    if hasattr(e, "read"):
        print(e.read().decode())
