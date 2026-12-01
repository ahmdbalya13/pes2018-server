# pes-server

Server privat PES 2018 (PS3) untuk R&D di jaringan lokal. Tahap 1: DNS pencatat.

## Isi
- `dns_logger.py`: DNS pencatat. Mencatat domain yang dicari PS3 dan meneruskannya ke 1.1.1.1.
- `.gitignore`: mencegah log, rekaman jaringan, dan data akun ikut terunggah.

## Pengaturan
Buka `dns_logger.py` dan sesuaikan:
- `BIND_IP`: IP LAN server Ubuntu (misalnya `192.168.1.10`).
- `HIJACK`: kosong dulu. Isi dengan kata kunci domain Konami setelah terlihat di `dns.log`.

## Menjalankan di server Ubuntu
```bash
sudo python3 dns_logger.py
```
Hentikan dengan Ctrl+C. Log tersimpan di `dns.log`.

## Menguji dari laptop
```
nslookup google.com 192.168.1.10
```

## Mengatur PS3
Settings, Network Settings, Internet Connection Settings, Custom, Wired:
IP Address Automatic, DNS Manual ke IP server (primary dan secondary sama), Proxy tidak dipakai.
Kembalikan DNS PS3 ke Automatic kalau skrip dihentikan.

## Catatan
- Jangan unggah `dns.log`, `.pcap`, `players.json`, atau `server.env`.
- Gunakan repositori Private.
