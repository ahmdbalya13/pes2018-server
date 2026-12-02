import socket, struct, datetime, threading, json, os

BASE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "bind_ip": "192.168.1.10",
    "dns_port": 53,
    "upstreams": ["1.1.1.1", "8.8.8.8"],
    "hijack": [],
}

def load_config():
    cfg = dict(DEFAULTS)
    path = os.path.join(BASE, "config.json")
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    return cfg

CFG = load_config()
BIND_IP = CFG["bind_ip"]
DNS_PORT = CFG["dns_port"]
UPSTREAMS = [(ip, 53) for ip in CFG["upstreams"]]
HIJACK = [h.lower().strip(".") for h in CFG["hijack"]]

QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 12: "PTR", 33: "SRV", 65: "HTTPS"}
lock = threading.Lock()

def log(msg):
    line = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    with lock:
        print(line, flush=True)
        with open(os.path.join(BASE, "dns.log"), "a") as f:
            f.write(line + "\n")

def parse_question(data):
    i, labels = 12, []
    while True:
        n = data[i]
        if n == 0:
            i += 1
            break
        labels.append(data[i + 1:i + 1 + n].decode(errors="replace"))
        i += n + 1
    qtype = struct.unpack("!H", data[i:i + 2])[0]
    return ".".join(labels), qtype, i + 4

def reply_a(data, qend, ip):
    head = data[:2] + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00"
    ans = b"\xc0\x0c\x00\x01\x00\x01" + struct.pack("!I", 60) + b"\x00\x04" + socket.inet_aton(ip)
    return head + data[12:qend] + ans

def reply_empty(data, qend):
    return data[:2] + b"\x81\x80" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:qend]

def reply_fail(data, qend):
    return data[:2] + b"\x81\x82" + b"\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:qend]

def is_hijacked(name):
    n = name.lower().strip(".")
    return any(n == h or n.endswith("." + h) for h in HIJACK)

def forward(data):
    for up_addr in UPSTREAMS:
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(2)
        try:
            up.sendto(data, up_addr)
            resp, _ = up.recvfrom(4096)
            return resp, up_addr[0]
        except socket.timeout:
            continue
        finally:
            up.close()
    return None, None

def handle(sock, data, addr):
    try:
        name, qtype, qend = parse_question(data)
    except Exception:
        return
    t = QTYPES.get(qtype, str(qtype))

    if is_hijacked(name):
        if qtype == 1:
            sock.sendto(reply_a(data, qend, BIND_IP), addr)
            log(f"{addr[0]} {name} {t} -> DIBELOKKAN ke {BIND_IP}")
        else:
            sock.sendto(reply_empty(data, qend), addr)
            log(f"{addr[0]} {name} {t} -> jawaban kosong (domain dibelokkan)")
        return

    resp, via = forward(data)
    if resp is None:
        sock.sendto(reply_fail(data, qend), addr)
        log(f"{addr[0]} {name} {t} -> TIMEOUT di semua upstream")
    else:
        sock.sendto(resp, addr)
        rcode = resp[3] & 0x0F
        jawaban = struct.unpack("!H", resp[6:8])[0]
        log(f"{addr[0]} {name} {t} -> diteruskan via {via} (rcode={rcode}, jawaban={jawaban})")

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((BIND_IP, DNS_PORT))
    log(f"DNS listening on {BIND_IP}:{DNS_PORT} | upstream={CFG['upstreams']} | hijack={HIJACK}")
    while True:
        data, addr = sock.recvfrom(512)
        threading.Thread(target=handle, args=(sock, data, addr), daemon=True).start()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Berhenti.")
