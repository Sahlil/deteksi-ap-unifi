require('dotenv').config();
const express = require('express');
const axios = require('axios');
const https = require('https');

const app = express();
const PORT = process.env.PORT || 3000;

const UNIFI_HOST = process.env.UNIFI_HOST;
const UNIFI_API_KEY = process.env.UNIFI_API_KEY;
const UNIFI_SITE = process.env.UNIFI_SITE || 'default';



// Instance Axios khusus untuk UniFi OS lokal (abaikan SSL self-signed)
const unifiApi = axios.create({
  baseURL: `https://${UNIFI_HOST}/proxy/network/integration/v1`,
  timeout: 15000,
  httpsAgent: new https.Agent({
    rejectUnauthorized: false,
  }),
  headers: {
    'X-API-KEY': UNIFI_API_KEY,
    Accept: 'application/json',
  },
});

// Fungsi pembantu mengambil IP asli pengunjung
function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = forwarded ? forwarded.split(',')[0].trim() : req.socket.remoteAddress;
  return rawIp ? rawIp.replace(/^::ffff:/, '') : '';
}

// Cache sederhana untuk Site ID agar tidak perlu request berulang kali
let cachedSiteId = null;

async function getSiteId() {
  if (cachedSiteId) return cachedSiteId;

  const { data } = await unifiApi.get('/sites');
  const sites = Array.isArray(data) ? data : data.data || [];

  // Cari site yang sesuai dengan UNIFI_SITE (misal: "default") atau ambil yang pertama
  const matched =
    sites.find(
      (s) =>
        s.internalReference === UNIFI_SITE ||
        s.name?.toLowerCase() === UNIFI_SITE.toLowerCase()
    ) || sites[0];

  if (!matched) {
    throw new Error('Tidak ada site yang ditemukan di UniFi Controller.');
  }

  cachedSiteId = matched.id;
  return cachedSiteId;
}

// Endpoint utama untuk deteksi Access Point berdasarkan IP
app.get('/api/cek-ap', async (req, res) => {
  try {
    const userIp = req.query.ip || getClientIp(req);
    const siteId = await getSiteId();

    // Ambil daftar client aktif dan daftar device (AP)
    const [clientsRes, devicesRes] = await Promise.all([
      unifiApi.get(`/sites/${siteId}/clients`, { params: { limit: 500 } }),
      unifiApi.get(`/sites/${siteId}/devices`, { params: { limit: 200 } }),
    ]);

    const clients = Array.isArray(clientsRes.data)
      ? clientsRes.data
      : clientsRes.data.data || [];
    const devices = Array.isArray(devicesRes.data)
      ? devicesRes.data
      : devicesRes.data.data || [];

    // Cari client berdasarkan IP Address
    const client = clients.find(
      (c) => c.ipAddress === userIp || c.ip === userIp
    );

    if (!client) {
      return res.status(404).json({
        sukses: false,
        pesan: `Perangkat dengan IP ${userIp} tidak ditemukan di daftar client aktif UniFi.`,
        ip: userIp,
      });
    }

    // Cocokkan ID/MAC Access Point tempat client terhubung
    const uplinkId = client.uplinkDeviceId || client.ap_mac;
    const apDevice = devices.find(
      (d) => d.id === uplinkId || d.macAddress === uplinkId || d.mac === uplinkId
    );

    return res.json({
      sukses: true,
      ip: client.ipAddress || client.ip,
      nama_device: client.name || client.hostname || client.macAddress || client.mac,
      mac_device: client.macAddress || client.mac,
      tipe_koneksi: client.type || (apDevice ? 'WIRELESS' : 'UNKNOWN'),
      terhubung_ke_ap: apDevice ? apDevice.name : uplinkId || 'Kabel (Wired)',
      model_ap: apDevice?.model || '-',
      sinyal_dbm: client.signalDbm ?? client.signal ?? '-',
      channel: client.channel ?? '-',
    });
  } catch (error) {
    console.error('URL Gagal:', error.config?.url);
    console.error('Status:', error.response?.status);
    console.error('Pesan UniFi:', error.response?.data || error.message);

    return res.status(500).json({
      sukses: false,
      pesan: 'Gagal mengambil data dari UniFi Controller.',
      detail: error.response?.data?.message || error.message,
    });
  }
});

// Halaman HTML sederhana untuk langsung dites di browser
app.get('/', (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="id">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Cek Access Point</title>
      <style>
        body { font-family: system-ui, sans-serif; max-width: 480px; margin: 40px auto; padding: 20px; }
        .card { border: 1px solid #ddd; border-radius: 12px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.05); }
        h2 { margin-top: 0; }
        .item { margin: 8px 0; }
        .label { font-weight: bold; color: #555; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>Status Koneksi WiFi Anda</h2>
        <div id="hasil">Mendeteksi Access Point...</div>
      </div>
      <script>
      const params = new URLSearchParams(window.location.search);
      const ipParam = params.get('ip') ? '?ip=' + encodeURIComponent(params.get('ip')) : '';

        fetch('/api/cek-ap' + ipParam)
            .then(res => res.json())
            .then(data => {
            const el = document.getElementById('hasil');
            if (!data.sukses) {
              el.innerHTML = '<p>' + data.pesan + '</p>';
              return;
            }
            el.innerHTML = \`
              <div class="item"><span class="label">Access Point:</span> \${data.terhubung_ke_ap}</div>
              <div class="item"><span class="label">Model AP:</span> \${data.model_ap}</div>
              <div class="item"><span class="label">Perangkat:</span> \${data.nama_device}</div>
              <div class="item"><span class="label">IP Address:</span> \${data.ip}</div>
              <div class="item"><span class="label">Tipe Koneksi:</span> \${data.tipe_koneksi}</div>
              <div class="item"><span class="label">Sinyal:</span> \${data.sinyal_dbm} dBm</div>
            \`;
          })
          .catch(() => {
            document.getElementById('hasil').innerHTML = '<p>Terjadi kesalahan saat menghubungi server.</p>';
          });
      </script>
    </body>
    </html>
  `);
});

app.listen(PORT, () => {
  console.log(`Server berjalan di http://localhost:${PORT}`);
});
