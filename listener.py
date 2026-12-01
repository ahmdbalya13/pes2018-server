# catch_all.py
import socket, threading, datetime

PORTS = [80, 443, 8080, 8443]   # tambah port dari hasil log/Wireshark

def listen(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(5)
    while True:
        c, a = s.accept()
        c.settimeout(5)
        try:
            d = c.recv(4096)
        except Exception:
            d = b""
        print(datetime.datetime.now(), port, a[0], len(d), d[:48].hex())
        with open(f"cap_{port}.bin", "ab") as f:
            f.write(d)
        c.close()

for p in PORTS:
    threading.Thread(target=listen, args=(p,), daemon=True).start()
input("Menangkap... tekan Enter untuk berhenti\n")