# Deteksi Access Point UniFi

Aplikasi Node.js sederhana untuk mengetahui Access Point (AP) UniFi yang sedang digunakan oleh perangkat berdasarkan alamat IP-nya. Aplikasi mengambil daftar client aktif dan perangkat dari UniFi Network Integration API, lalu mencocokkan client dengan AP. Tersedia halaman web sederhana untuk menampilkan hasil serta endpoint JSON untuk integrasi.

## Persyaratan

- Node.js dan npm
- UniFi Controller/UniFi Network yang dapat diakses dari mesin tempat aplikasi berjalan
- API key UniFi Network Integration API dengan akses untuk membaca site, client, dan perangkat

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

Respons sukses API mencakup alamat IP, nama dan MAC perangkat, tipe koneksi, AP yang digunakan, model AP, kekuatan sinyal, serta channel. Jika client tidak ditemukan, endpoint mengembalikan HTTP `404`; jika gagal mengakses UniFi Controller, endpoint mengembalikan HTTP `500`.

## Catatan

- Endpoint mengambil hingga 500 client dan 200 perangkat dari site UniFi.
- Konfigurasi HTTPS pada koneksi ke UniFi menonaktifkan verifikasi sertifikat TLS. Gunakan aplikasi hanya pada lingkungan jaringan yang dipercaya.
- Simpan API key di `.env` dan jangan membagikan atau mengunggah file tersebut. File `.env` sudah dikecualikan dari Git.
