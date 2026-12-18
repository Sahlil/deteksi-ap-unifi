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
      <title>Status Koneksi Wi-Fi</title>
      <link rel="preconnect" href="https://fonts.googleapis.com">
      <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
      <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
      <style>
        :root {
          --bg: #0a0e14;
          --panel: #10161f;
          --border: rgba(255, 255, 255, 0.08);
          --text: #e7ecf1;
          --muted: #7c8793;
          --good: #35d399;
          --mid: #e8a33d;
          --bad: #f2554b;
        }

        * { box-sizing: border-box; }

        html, body {
          height: 100%;
        }

        body {
          margin: 0;
          font-family: 'IBM Plex Sans', system-ui, sans-serif;
          color: var(--text);
          background:
            radial-gradient(60% 50% at 50% 0%, rgba(53, 211, 153, 0.10), transparent 70%),
            var(--bg);
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
        }

        .panel {
          width: 100%;
          max-width: 400px;
          background: var(--panel);
          border: 1px solid var(--border);
          border-radius: 4px;
          padding: 32px 28px;
        }

        .signal {
          display: flex;
          align-items: flex-end;
          justify-content: center;
          gap: 5px;
          height: 36px;
          margin: 0 auto 20px;
        }

        .signal span {
          width: 7px;
          background: var(--border);
          border-radius: 1px;
          height: 8px;
          transform-origin: bottom;
          transition: height 0.5s cubic-bezier(0.2, 0.8, 0.2, 1), background 0.4s ease;
        }
        .signal span:nth-child(1) { height: 10px; }
        .signal span:nth-child(2) { height: 18px; }
        .signal span:nth-child(3) { height: 26px; }
        .signal span:nth-child(4) { height: 34px; }

        .signal.pulse span {
          animation: pulse 1.4s ease-in-out infinite;
        }
        .signal.pulse span:nth-child(2) { animation-delay: 0.15s; }
        .signal.pulse span:nth-child(3) { animation-delay: 0.3s; }
        .signal.pulse span:nth-child(4) { animation-delay: 0.45s; }

        @keyframes pulse {
          0%, 100% { opacity: 0.35; }
          50% { opacity: 0.9; }
        }

        h1 {
          margin: 0 0 4px;
          font-size: 18px;
          font-weight: 600;
          text-align: center;
          letter-spacing: 0.01em;
        }

        .subtitle {
          margin: 0 0 28px;
          font-size: 13px;
          color: var(--muted);
          text-align: center;
        }

        .rows {
          border-top: 1px solid var(--border);
        }

        .row {
          display: flex;
          align-items: baseline;
          justify-content: space-between;
          gap: 16px;
          padding: 11px 0;
          border-bottom: 1px solid var(--border);
        }

        .row .label {
          font-size: 13px;
          color: var(--muted);
          flex-shrink: 0;
        }

        .row .value {
          font-family: 'IBM Plex Mono', monospace;
          font-size: 13px;
          text-align: right;
          word-break: break-word;
        }

        .row .value.good { color: var(--good); }
        .row .value.mid { color: var(--mid); }
        .row .value.bad { color: var(--bad); }

        .message {
          padding: 18px 0 4px;
          font-size: 14px;
          color: var(--muted);
          text-align: center;
          line-height: 1.5;
        }

        .message.error { color: var(--bad); }

        @media (prefers-reduced-motion: reduce) {
          .signal span, .signal.pulse span { animation: none !important; transition: none !important; }
        }
      </style>
    </head>
    <body>
      <main class="panel">
        <div class="signal pulse" id="signal">
          <span></span><span></span><span></span><span></span>
        </div>
        <h1>Status koneksi Wi-Fi Anda</h1>
        <p class="subtitle" id="subtitle">Mencari access point&hellip;</p>
        <div id="hasil"></div>
      </main>
      <script>
      const params = new URLSearchParams(window.location.search);
      const ipParam = params.get('ip') ? '?ip=' + encodeURIComponent(params.get('ip')) : '';

      const signalEl = document.getElementById('signal');
      const bars = signalEl.querySelectorAll('span');
      const subtitleEl = document.getElementById('subtitle');
      const hasilEl = document.getElementById('hasil');

      function strengthFromDbm(dbm) {
        const n = Number(dbm);
        if (Number.isNaN(n)) return 0;
        if (n >= -55) return 4;
        if (n >= -67) return 3;
        if (n >= -75) return 2;
        return 1;
      }

      function colorClassFromDbm(dbm) {
        const n = Number(dbm);
        if (Number.isNaN(n)) return '';
        if (n >= -67) return 'good';
        if (n >= -75) return 'mid';
        return 'bad';
      }

      function row(label, value, valueClass) {
        return '<div class="row"><span class="label">' + label + '</span>' +
          '<span class="value' + (valueClass ? ' ' + valueClass : '') + '">' + value + '</span></div>';
      }

      function setBars(level, accentClass) {
        bars.forEach((bar, i) => {
          bar.style.background = i < level ? 'var(--' + (accentClass || 'good') + ')' : 'var(--border)';
        });
      }

      fetch('/api/cek-ap' + ipParam)
        .then(res => res.json())
        .then(data => {
          signalEl.classList.remove('pulse');

          if (!data.sukses) {
            setBars(0);
            subtitleEl.textContent = 'Tidak terhubung';
            hasilEl.innerHTML = '<p class="message error">' + data.pesan + '</p>';
            return;
          }

          const strengthClass = colorClassFromDbm(data.sinyal_dbm);
          setBars(strengthFromDbm(data.sinyal_dbm), strengthClass || 'good');
          subtitleEl.textContent = data.ip;

          hasilEl.innerHTML =
            '<div class="rows">' +
            row('Access point', data.terhubung_ke_ap) +
            row('Model AP', data.model_ap) +
            row('Perangkat', data.nama_device) +
            row('Tipe koneksi', data.tipe_koneksi) +
            row('Kekuatan sinyal', data.sinyal_dbm + ' dBm', strengthClass) +
            '</div>';
        })
        .catch(() => {
          signalEl.classList.remove('pulse');
          setBars(0);
          subtitleEl.textContent = 'Tidak terhubung';
          hasilEl.innerHTML = '<p class="message error">Terjadi kesalahan saat menghubungi server. Coba muat ulang halaman.</p>';
        });
      </script>
    </body>
    </html>
  `);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server berjalan di http://0.0.0.0:${PORT}`);
});

