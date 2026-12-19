# Deteksi Access Point UniFi

Aplikasi Node.js sederhana untuk mengetahui Access Point (AP) UniFi yang sedang digunakan oleh perangkat berdasarkan alamat IP-nya. Aplikasi mengambil daftar client aktif dan perangkat dari UniFi Network Integration API, lalu mencocokkan client dengan AP. Tersedia halaman web sederhana untuk menampilkan hasil serta endpoint JSON untuk integrasi.

## Persyaratan

- Node.js 22.5 atau lebih baru dan npm
- UniFi Controller/UniFi Network yang dapat diakses dari mesin tempat aplikasi berjalan
- API key UniFi Network Integration API dengan akses untuk membaca site, client, dan perangkat
- Utilitas `ping` dan `ip` (iproute2) di server untuk pemeriksaan jaringan

## Instalasi

1. Masuk ke direktori proyek.
2. Pasang dependensi:

   ```bash
   npm install
   ```

3. Buat file konfigurasi lokal dari contoh:

   ```bash
   cp .env.example .env
   ```

4. Edit `.env` dan isi nilai yang sesuai:

   | Variabel | Keterangan |
   | --- | --- |
   | `UNIFI_HOST` | Host atau alamat IP UniFi Controller |
   | `UNIFI_PORT` | Port controller pada contoh konfigurasi. **Saat ini variabel ini belum digunakan oleh aplikasi.** |
   | `UNIFI_USER` | Tersedia di contoh konfigurasi, tetapi saat ini belum digunakan oleh aplikasi. |
   | `UNIFI_SITE` | Nama atau internal reference site yang dicari. Jika tidak cocok, aplikasi menggunakan site pertama yang tersedia. |
   | `PORT` | Port HTTP aplikasi; jika tidak diisi, aplikasi menggunakan `3000`. |
   | `UNIFI_API_KEY` | API key untuk mengakses UniFi Network Integration API. |
   | `DB_PATH` | Lokasi file SQLite; default `./data/visitors.sqlite`. Direktori dibuat otomatis. |
   | `GATEWAY_HOST` | Alamat gateway yang akan di-ping. Kosongkan untuk mencoba mendeteksi default gateway dengan `ip route`. |
   | `INTERNET_CHECK_HOST` | IP/domain untuk uji konektivitas internet; default `8.8.8.8`. |
   | `PUBLIC_IP_URL` | Layanan untuk mendeteksi IP publik; default menggunakan `https://api.ipify.org?format=json`. |
   | `TRUST_PROXY` | Opsional: alamat atau CIDR reverse proxy tepercaya, dipisahkan koma. Biarkan kosong jika server menerima koneksi langsung. |

   Aplikasi membentuk URL API sebagai `https://<UNIFI_HOST>/proxy/network/integration/v1`; pastikan controller dapat dijangkau di alamat tersebut.

5. Jalankan server:

   ```bash
   node server.js
   ```

   Setelah berjalan, buka `http://localhost:3000` (atau port yang ditentukan melalui `PORT`).

## Penggunaan

- Halaman web: buka `/` untuk melihat status koneksi perangkat yang mengakses halaman.
- API: `GET /api/cek-ap` mendeteksi perangkat berdasarkan IP pengunjung.
- IP tertentu: `GET /api/cek-ap?ip=192.168.1.10` untuk mencari alamat IP secara eksplisit.
- `GET /api/ping` menjadi target ringan tombol **Cek ping ke server**.
- `GET /api/download-test?mb=2` mengirim file acak 1–5 MB untuk tombol **Tes kecepatan unduh** (perangkat → server kantor, bukan ke internet).

Respons sukses API mencakup alamat IP, nama dan MAC perangkat, tipe koneksi, AP yang digunakan, model AP, kekuatan sinyal, serta channel. Jika client tidak ditemukan, endpoint mengembalikan HTTP `404`; jika gagal mengakses UniFi Controller, endpoint mengembalikan HTTP `500`.

## Data pengunjung dan SQLite

Halaman menampilkan pemberitahuan bahwa data diagnostik dikumpulkan otomatis. Browser mengirimkan user-agent, perkiraan OS/browser/jenis perangkat, status online, dan nilai koneksi yang didukung browser (`effectiveType`, downlink, dan RTT). Nilai koneksi hanya tersedia di sebagian browser. Tombol ping mengukur waktu request dari browser ke server aplikasi.

Backend menyimpan alamat IP pengunjung dan reverse DNS (jika IP lokal memiliki PTR), serta event kunjungan, perubahan koneksi, dan tes ping ke tabel `visitor_events`. Pemeriksaan gateway, internet, dan IP publik kantor disimpan sebagai snapshot di tabel `server_checks`; hasil pemeriksaan di-cache selama 60 detik. Hostname reverse DNS disimpan di database, tidak ditampilkan ke pengunjung. Status online/offline di halaman berubah langsung; event offline tidak dapat mencapai server saat koneksi benar-benar terputus.

Selain itu browser juga mengirim dan halaman menampilkan:

| Kelompok | Kolom `visitor_events` |
| --- | --- |
| Perangkat & browser | `screen_width`, `screen_height`, `pixel_ratio`, `cpu_cores`, `device_memory_gb` (Chromium saja), `language`, `time_zone`, `battery_level_pct`, `battery_charging` (Chrome/Edge saja) |
| Jam perangkat | `client_clock_skew_ms` = jam server − jam perangkat, dihitung server; di halaman ditandai merah jika selisih > 60 detik |
| Performa & jaringan | `nav_dns_ms`, `nav_tcp_ms`, `nav_tls_ms`, `nav_ttfb_ms`, `nav_load_ms` (Navigation Timing), `download_mbps`, `download_bytes`, `webrtc_candidates` |
| Konteks | `screen_orientation`, `secure_context`, `supports_websocket`, `supports_service_worker` |

Event tambahan: `download-test`, `orientation-change`, `battery-change`. Kolom baru ditambahkan otomatis ke database lama saat server dijalankan. Saat perangkat offline, halaman langsung menampilkan banner peringatan. Kandidat WebRTC di browser modern biasanya berupa alamat `*.local` (mDNS), bukan IP asli.

File database default dibuat di `data/visitors.sqlite` dan tidak dimasukkan ke Git. Contoh untuk memeriksa tabel (memerlukan program SQLite CLI):

```bash
sqlite3 data/visitors.sqlite \
  'SELECT created_at, client_ip, os_name, browser_name, event_type FROM visitor_events ORDER BY id DESC LIMIT 20;'
```

Database menyimpan alamat IP, hostname lokal, dan metadata perangkat/jaringan. Batasi akses ke mesin dan file database, tentukan masa retensi sesuai kebijakan organisasi, serta berikan pemberitahuan privasi yang sesuai. Jika aplikasi berada di belakang proxy, konfigurasi `TRUST_PROXY` hanya dengan alamat/range proxy yang benar agar alamat pengunjung tidak dapat dipalsukan melalui header.

## Catatan

- Endpoint mengambil hingga 500 client dan 200 perangkat dari site UniFi.
- Pemeriksaan IP publik menggunakan layanan `PUBLIC_IP_URL`, yang secara default adalah ipify.
- Ping dan pemeriksaan IP publik yang gagal dicatat sebagai tidak tersedia; event pengunjung tetap disimpan.
- Konfigurasi HTTPS pada koneksi ke UniFi menonaktifkan verifikasi sertifikat TLS. Gunakan aplikasi hanya pada lingkungan jaringan yang dipercaya.
- Simpan API key di `.env` dan jangan membagikan atau mengunggah file tersebut. File `.env` sudah dikecualikan dari Git.
