import socket, struct, datetime

BIND_IP  = "192.168.1.10"
UPSTREAM = ("1.1.1.1", 53)
HIJACK   = []   # kosong dulu: hanya mencatat dan meneruskan

QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT", 12: "PTR", 33: "SRV", 65: "HTTPS"}

def log(msg):
    line = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    print(line, flush=True)
    with open("dns.log", "a") as f:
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

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((BIND_IP, 53))
log(f"DNS listening on {BIND_IP}:53")

while True:
    data, addr = sock.recvfrom(512)
    try:
        name, qtype, qend = parse_question(data)
    except Exception:
        continue
    t = QTYPES.get(qtype, str(qtype))

    if qtype == 1 and any(k in name.lower() for k in HIJACK):
        sock.sendto(reply_a(data, qend, BIND_IP), addr)
        log(f"{addr[0]} {name} {t} -> DIBELOKKAN ke {BIND_IP}")
        continue

    up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    up.settimeout(3)
    try:
        up.sendto(data, UPSTREAM)
        resp, _ = up.recvfrom(4096)
        sock.sendto(resp, addr)
        rcode = resp[3] & 0x0F
        jawaban = struct.unpack("!H", resp[6:8])[0]
        log(f"{addr[0]} {name} {t} -> diteruskan (rcode={rcode}, jawaban={jawaban})")
    except socket.timeout:
        log(f"{addr[0]} {name} {t} -> TIMEOUT")
    finally:
        up.close()
