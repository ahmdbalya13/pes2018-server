import socket, threading, json, datetime, os, struct

BASE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {"tcp_ports": [80, 443, 8080, 8443], "udp_ports": [3478, 3479]}

def load_config():
    cfg = dict(DEFAULTS)
    path = os.path.join(BASE, "config.json")
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    return cfg

CFG = load_config()
TCP_PORTS = CFG["tcp_ports"]
UDP_PORTS = CFG["udp_ports"]

LOGDIR = os.path.join(BASE, "logs")
os.makedirs(LOGDIR, exist_ok=True)
lock = threading.Lock()

def log(**kw):
    kw = {"t": datetime.datetime.now().isoformat(timespec="milliseconds"), **kw}
    line = json.dumps(kw)
    with lock:
        print(line, flush=True)
        with open(os.path.join(LOGDIR, "events.jsonl"), "a") as f:
            f.write(line + "\n")

def handle_tcp(conn, addr, port):
    log(kind="tcp_open", peer=addr[0], port=port)
    conn.settimeout(10)
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            log(kind="tcp_data", peer=addr[0], port=port, size=len(data), hex=data[:64].hex())
            with open(os.path.join(LOGDIR, f"raw_tcp_{port}.bin"), "ab") as f:
                f.write(data)
    except Exception:
        pass
    finally:
        conn.close()
        log(kind="tcp_close", peer=addr[0], port=port)

def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
    except OSError as e:
        log(kind="bind_failed", proto="tcp", port=port, error=str(e))
        return
    s.listen(5)
    log(kind="listening", proto="tcp", port=port)
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_tcp, args=(conn, addr, port), daemon=True).start()

STUN_MAGIC = 0x2112A442

def stun_reply(data, addr):
    if len(data) < 20:
        return None
    mtype, mlen, cookie = struct.unpack("!HHI", data[:8])
    if mtype != 0x0001 or cookie != STUN_MAGIC:
        return None
    txid = data[8:20]
    ip_int = struct.unpack("!I", socket.inet_aton(addr[0]))[0]
    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1,
                       addr[1] ^ (STUN_MAGIC >> 16), ip_int ^ STUN_MAGIC)
    return struct.pack("!HHI", 0x0101, len(attr), STUN_MAGIC) + txid + attr

def udp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", port))
    except OSError as e:
        log(kind="bind_failed", proto="udp", port=port, error=str(e))
        return
    log(kind="listening", proto="udp", port=port)
    while True:
        data, addr = s.recvfrom(4096)
        log(kind="udp_data", peer=addr[0], src_port=addr[1], port=port, size=len(data), hex=data[:64].hex())
        with open(os.path.join(LOGDIR, f"raw_udp_{port}.bin"), "ab") as f:
                    if port in (3478, 3479):
                        resp = stun_reply(data, addr)
                        if resp:
                            s.sendto(resp, addr)
                            log(kind="stun_reply", peer=addr[0], src_port=addr[1], port=port, size=len(resp), hex=resp.hex())
                        f.write(data)

def main():
    for p in TCP_PORTS:
        threading.Thread(target=tcp_server, args=(p,), daemon=True).start()
    for p in UDP_PORTS:
        threading.Thread(target=udp_server, args=(p,), daemon=True).start()
    print("Menangkap... tekan Ctrl+C untuk berhenti", flush=True)
    threading.Event().wait()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Berhenti.")
