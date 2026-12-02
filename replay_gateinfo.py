#!/usr/bin/env python3
"""Ambil request POST /ntl/api/GateInfo.php dari file pcap, kirim ulang
persis apa adanya ke server ntl Konami yang asli, lalu tampilkan jawabannya.

Pemakaian:
    python3 replay_gateinfo.py [file.pcap] [IP-ntl] [port]

Contoh:
    python3 replay_gateinfo.py pes.pcap 75.2.102.62

Hasil disimpan di gateinfo_request.bin dan gateinfo_response.bin.
JANGAN commit kedua file itu ke GitHub (bisa memuat ID konsol atau token).
"""
import socket
import struct
import sys

PCAP = sys.argv[1] if len(sys.argv) > 1 else "pes.pcap"
REAL_IP = sys.argv[2] if len(sys.argv) > 2 else "75.2.102.62"
REAL_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 80
MARKER = b"POST /ntl/api/GateInfo.php"


def read_packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            sys.exit("File pcap kosong atau rusak.")
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            sys.exit("Format file tidak dikenali (bukan pcap klasik).")
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            caplen = struct.unpack(end + "I", ph[8:12])[0]
            yield f.read(caplen)


def parse_tcp(pkt):
    """Kembalikan (src_ip, src_port, dst_port, seq, payload) atau None."""
    if len(pkt) < 54 or pkt[12:14] != b"\x08\x00" or pkt[23] != 6:
        return None
    ihl = (pkt[14] & 0x0F) * 4
    total = struct.unpack("!H", pkt[16:18])[0]
    t = 14 + ihl
    sport, dport, seq = struct.unpack("!HHI", pkt[t:t + 8])
    toff = (pkt[t + 12] >> 4) * 4
    payload = pkt[t + toff:14 + total]
    return socket.inet_ntoa(pkt[26:30]), sport, dport, seq, payload


def printable(data):
    return "".join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else "."
                   for b in data)


def main():
    streams = {}
    for pkt in read_packets(PCAP):
        r = parse_tcp(pkt)
        if r and r[2] == 80 and r[4]:
            src, sport, _, seq, payload = r
            streams.setdefault((src, sport), {})[seq] = payload

    request = None
    for segs in streams.values():
        data = b"".join(segs[k] for k in sorted(segs))
        if data.startswith(MARKER):
            request = data
            break
    if request is None:
        sys.exit("Request GateInfo tidak ditemukan di " + PCAP)

    with open("gateinfo_request.bin", "wb") as f:
        f.write(request)
    print("=== REQUEST (%d byte) ===" % len(request))
    print(printable(request))

    print("\nMengirim ke %s:%d ..." % (REAL_IP, REAL_PORT))
    resp = b""
    try:
        s = socket.create_connection((REAL_IP, REAL_PORT), timeout=10)
        s.settimeout(5)
        s.sendall(request)
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
    except socket.timeout:
        pass  # koneksi keep-alive: server tidak menutup, jadi berhenti menunggu
    except OSError as e:
        print("Gagal terhubung:", e)

    with open("gateinfo_response.bin", "wb") as f:
        f.write(resp)
    print("\n=== RESPONSE (%d byte) ===" % len(resp))
    print(printable(resp))
    if resp:
        print("\n(hex 128 byte pertama): " + resp[:128].hex())


if __name__ == "__main__":
    main()
