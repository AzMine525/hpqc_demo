# Demo HPQC dengan tiga terminal

Debian menjalankan client dan monitor, sedangkan Ubuntu menjalankan server. Chat memakai `enp0s8` di jaringan eksperimen `10.10.30.0/24`. Telemetry Ubuntu memakai SSH di jalur manajemen `enp0s3`. Pada 30 November 2026, Windows dapat masuk ke kedua VM melalui alias `debian-pqc` dan `ubuntu-pqc`. SSH langsung dari Debian ke `research2@10.10.20.5` mencapai Ubuntu melalui `enp0s3`, lalu autentikasi ditolak. Gunakan relay latar belakang Windows dengan akses SSH yang sudah tersedia.

## Salin source dari Windows

Jalankan dari root workspace PowerShell. Periksa `git status --short` pada masing-masing VM dan pastikan `config.py`, `protocol/transport.py`, `crypto_engine/kem.py`, dan `crypto_engine/kdf.py` pada `HEAD` guest cocok dengan workspace. Perintah berikut membuat salinan khusus demo dari source yang sudah ada pada guest, lalu menyalin file runtime yang berubah lewat SCP. Pilih ID baru untuk tiap percobaan agar JSONL dan PCAP berbeda. Jalankan setelah deployment manual disetujui.

```powershell
$run = 'demo-20261130-01'
$stage = "hpqc_demo/private-data/$run"
$opts = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no')
foreach ($vm in @('debian-pqc','ubuntu-pqc')) {
    ssh @opts $vm "cd hpqc_demo && mkdir -p private-data && mkdir private-data/$run && git archive HEAD config.py crypto_engine protocol | tar -x -C private-data/$run"
    if ($LASTEXITCODE) { throw "Gagal menyiapkan $vm" }
    scp @opts chat.py client.py server.py monitor.py "${vm}:$stage/"
    if ($LASTEXITCODE) { throw "Gagal menyalin entry point ke $vm" }
    scp @opts crypto_engine/aead.py "${vm}:$stage/crypto_engine/"
    if ($LASTEXITCODE) { throw "Gagal menyalin AEAD ke $vm" }
    scp @opts protocol/handshake.py protocol/session.py protocol/trace.py protocol/tcp_capture.py protocol/monitoring.py "${vm}:$stage/protocol/"
    if ($LASTEXITCODE) { throw "Gagal menyalin modul protokol ke $vm" }
}
```

Pastikan Python yang dipakai kedua guest dapat menjalankan `import pqcrypto, cryptography`. Contoh memakai `.venv` proyek. Debian memakai `tcpdump` yang sudah tersedia. Jika izin capture sudah tersedia bagi akun `research`, hilangkan `--sudo-capture` dan lewati `sudo -v`. Hak `sudo` hanya dipakai proses capture.

## Jalankan relay dan tiga terminal

Pada Debian, `ip -4 route get 10.10.30.10` harus menunjukkan `enp0s8` dan `ip -4 route get 10.10.20.5` harus menunjukkan `enp0s3`. Pastikan alias SSH Windows masih menuju port manajemen 2223 (Debian) dan 2222 (Ubuntu).

Sebelum membuka chat, mulai relay dari PowerShell Windows yang sama dengan SCP. Job meneruskan JSONL Ubuntu ke direktori privat Debian melalui dua sesi SSH. Periksa status dengan `Get-Job -Name "HPQC-$run"` dan output dengan `Receive-Job $relay -Keep` jika event server belum terlihat.

```powershell
New-Item -ItemType Directory -Force captures | Out-Null
$stopRelay = Join-Path $pwd "captures/$run.stop-relay"
$relay = Start-Job -Name "HPQC-$run" -FilePath .\experiments\monitor_relay.ps1 -ArgumentList $run,$stopRelay
```

Jika SSH langsung Debian → Ubuntu sudah berfungsi lewat `enp0s3` dengan host key dan kredensial yang terverifikasi, monitor dapat membaca log sendiri. Gunakan `--remote research2@10.10.20.5 --remote-log "/home/research2/hpqc_demo/captures/$RUN/server.jsonl"` pada Terminal 3 dan lewati job Windows. Monitor memeriksa rute terlebih dahulu dan mengikat koneksi SSH ke `enp0s3`.

**Terminal 3 — Debian, monitor.** Mulai pertama dan tunggu `Capture siap`.

```bash
RUN=demo-20261130-01
cd "$HOME/hpqc_demo/private-data/$RUN"
sudo -v
"$HOME/hpqc_demo/.venv/bin/python" -B monitor.py --interface enp0s8 --port 5050 \
  --trace-dir "$HOME/hpqc_demo/captures/$RUN" --pcap "$HOME/hpqc_demo/captures/$RUN/hpqc.pcap" --sudo-capture
```

**Terminal 2 — Ubuntu, server.** Mulai kedua dan tunggu `Menunggu koneksi`.

```bash
RUN=demo-20261130-01
cd "$HOME/hpqc_demo/private-data/$RUN"
"$HOME/hpqc_demo/.venv/bin/python" -B chat.py server --host 10.10.30.10 --port 5050 \
  --trace --trace-dir "$HOME/hpqc_demo/captures/$RUN"
```

**Terminal 1 — Debian, client.** Mulai terakhir.

```bash
RUN=demo-20261130-01
cd "$HOME/hpqc_demo/private-data/$RUN"
"$HOME/hpqc_demo/.venv/bin/python" -B chat.py client --host 10.10.30.10 --port 5050 \
  --trace --trace-dir "$HOME/hpqc_demo/captures/$RUN"
```

## Presentasikan hasil

1. Kirim `HELLO123` dari Debian. Balas `HALO4567` dari Ubuntu. Keduanya menampilkan teks pada terminal penerima dan detail kriptografi pada Terminal 3. Kirim `REPEAT` tiga kali dari Debian dalam sesi yang sama. Amati sequence, nonce, dan ciphertext yang berubah pada arah tersebut.
2. Di **PHASE 1**, tunjukkan keygen, encapsulation, decapsulation, dan HKDF-SHA512 yang menurunkan dua kunci AES 32 byte. Fingerprint SHA-256 adalah ringkasan public key yang dibuat ML-KEM. Decapsulation dapat menghasilkan keluaran melalui implicit rejection. Autentikasi AES-GCM yang berhasil pada kedua penerima memberi bukti fungsional bahwa kedua arah mempunyai kunci yang sesuai. Identitas peer perlu dibuktikan tersendiri.
3. Di **PHASE 2**, amati `[APP]` untuk nonce, panjang plaintext, durasi lokal, dan hasil autentikasi. `[NET]` menunjukkan frame dari PCAP. `[MATCH]` terbit setelah tuple, ID sesi, arah, urutan dan SHA-256 seluruh ciphertext + tag cocok. `sendall` dan TCP ACK masing-masing menunjukkan aktivitas pengiriman dan transport. Bukti dekripsi ada di `[APP] Authentication verified`. `Pending` atau `INCOMPLETE` berarti bukti belum lengkap. Durasi lokal dapat dipengaruhi overhead tracing dan penjadwalan proses.
4. Ketik `/quit` untuk menutup sesi dan lihat **SESSION SUMMARY**. Jika peer masih menunggu input, ketik `/quit` di terminal itu. Untuk melihat sesi baru, jalankan kembali server dan client dengan Terminal 3 tetap hidup. Untuk mendemonstrasikan independensi, tekan `Ctrl+C` hanya di Terminal 3 saat chat aktif, lalu kirim satu pesan tambahan. File PCAP berisi paket hingga capture dihentikan. Hentikan relay Windows dengan `New-Item -ItemType File -Path $stopRelay` lalu `Wait-Job $relay -Timeout 5`.

Default JSONL menyimpan panjang plaintext dan data publik. Untuk data sintetis, `--show-plaintext` pada endpoint memasukkan teks ke JSONL dan opsi yang sama pada monitor menampilkannya. `--full-hex` menampilkan semua byte ciphertext yang berhasil ditangkap. Gunakan direktori percobaan baru untuk demo plaintext.

## Bandingkan PCAP di Wireshark

Dari PowerShell Windows, setelah monitor berhenti, salin file ke direktori capture lokal yang diabaikan Git.

```powershell
New-Item -ItemType Directory -Force captures | Out-Null
scp @opts "debian-pqc:hpqc_demo/captures/$run/hpqc.pcap" "captures/$run.pcap"
```

Buka file itu di Wireshark. Pakai filter `tcp.port == 5050`, pilih koneksi, lalu **Follow → TCP Stream**. Pilih satu arah dan **Hex Dump**. Cocokkan nomor paket penyelesai frame pada `[NET]`. Setiap frame diawali panjang body 4 byte big-endian. Frame pertama server → client berisi public key 1.184 byte. Frame pertama client → server berisi KEM ciphertext 1.088 byte. Frame berikutnya berisi ciphertext dan tag di 16 byte terakhir body. Cocokkan hex dengan monitor, termasuk panjang body ditambah empat byte prefix. Nonce berasal dari sequence lokal sehingga tidak memiliki kolom tersendiri di wire.

Untuk mengulang analisis di Debian, jalankan `monitor.py --read-pcap "$HOME/hpqc_demo/captures/$RUN/hpqc.pcap" --trace-dir "$HOME/hpqc_demo/captures/$RUN" --port 5050 --full-hex` dengan interpreter yang sama. Parser menggabungkan prefix TCP yang berurutan dan retransmisi konsisten. Gap, urutan paket yang ambigu, dan capture yang mulai di tengah koneksi ditandai `INCOMPLETE`.
