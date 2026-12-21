# Krypterer romdata for Lunsjrom-TV. Bruk: python3 encrypt_rooms.py keys.json rooms.json > roomsEnc.json
import json, base64, os, sys
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
b64 = lambda b: base64.b64encode(b).decode()
keys = json.load(open(sys.argv[1], encoding="utf-8"))
rooms = json.load(open(sys.argv[2], encoding="utf-8"))
pub = serialization.load_der_public_key(base64.b64decode(keys["pub"]))
k = AESGCM.generate_key(256); iv = os.urandom(12)
ct = AESGCM(k).encrypt(iv, json.dumps(rooms, ensure_ascii=False).encode(), None)
ek = pub.encrypt(k, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
print(json.dumps({"v": 1, "ek": b64(ek), "iv": b64(iv), "ct": b64(ct)}))
