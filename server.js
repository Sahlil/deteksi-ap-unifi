require('dotenv').config();
const express = require('express');
const axios = require('axios');
const https = require('https');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns').promises;
const net = require('node:net');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const execFileAsync = promisify(execFile);
const DB_PATH = path.resolve(process.env.DB_PATH || './data/visitors.sqlite');
const trustedProxies = (process.env.TRUST_PROXY || '')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean);

if (trustedProxies.length) app.set('trust proxy', trustedProxies);

const UNIFI_HOST = process.env.UNIFI_HOST;
const UNIFI_API_KEY = process.env.UNIFI_API_KEY;
const UNIFI_SITE = process.env.UNIFI_SITE || 'default';

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  CREATE TABLE IF NOT EXISTS server_checks (
    id INTEGER PRIMARY KEY,
    checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    gateway_host TEXT,
    gateway_status TEXT NOT NULL,
    gateway_latency_ms REAL,
    internet_host TEXT NOT NULL,
    internet_status TEXT NOT NULL,
    internet_latency_ms REAL,
    office_public_ip TEXT
  );

  CREATE TABLE IF NOT EXISTS visitor_events (
    id INTEGER PRIMARY KEY,
    visit_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    client_ip TEXT,
    reverse_dns TEXT,
    user_agent TEXT,
    os_name TEXT,
    browser_name TEXT,
    device_type TEXT,
    platform_hint TEXT,
    effective_type TEXT,
    downlink_mbps REAL,
    rtt_ms REAL,
    is_online INTEGER,
    client_ping_ms REAL,
    server_check_id INTEGER REFERENCES server_checks(id)
  );

  CREATE INDEX IF NOT EXISTS idx_visitor_events_created_at
    ON visitor_events(created_at);
  CREATE INDEX IF NOT EXISTS idx_visitor_events_visit_id
    ON visitor_events(visit_id);
`);

// Kolom tambahan dari browser pengunjung. Ditambahkan via migrasi agar database lama tetap jalan.
// [nama kolom, tipe SQLite, fungsi sanitasi]
const CLIENT_FIELDS = [
  // Perangkat & browser
  ['screen_width', 'INTEGER', (v) => intInRange(v, 0, 100_000)],
  ['screen_height', 'INTEGER', (v) => intInRange(v, 0, 100_000)],
  ['pixel_ratio', 'REAL', (v) => finiteNumber(v, 20)],
  ['cpu_cores', 'INTEGER', (v) => intInRange(v, 0, 1024)],
  ['device_memory_gb', 'REAL', (v) => finiteNumber(v, 1024)],
  ['language', 'TEXT', (v) => boundedString(v, 50)],
  ['time_zone', 'TEXT', (v) => boundedString(v, 80)],
  ['battery_level_pct', 'REAL', (v) => finiteNumber(v, 100)],
  ['battery_charging', 'INTEGER', boolToInt],
  // Performa & jaringan
  ['nav_dns_ms', 'REAL', (v) => finiteNumber(v, 600_000)],
  ['nav_tcp_ms', 'REAL', (v) => finiteNumber(v, 600_000)],
  ['nav_tls_ms', 'REAL', (v) => finiteNumber(v, 600_000)],
  ['nav_ttfb_ms', 'REAL', (v) => finiteNumber(v, 600_000)],
  ['nav_load_ms', 'REAL', (v) => finiteNumber(v, 600_000)],
  ['download_mbps', 'REAL', (v) => finiteNumber(v, 100_000)],
  ['download_bytes', 'INTEGER', (v) => intInRange(v, 0, 100_000_000)],
  ['webrtc_candidates', 'TEXT', (v) => boundedString(v, 1000)],
  // Interaksi & konteks
  ['screen_orientation', 'TEXT', (v) => boundedString(v, 40)],
  ['secure_context', 'INTEGER', boolToInt],
  ['supports_websocket', 'INTEGER', boolToInt],
  ['supports_service_worker', 'INTEGER', boolToInt],
];

{
  const existing = new Set(
    db.prepare('PRAGMA table_info(visitor_events)').all().map((col) => col.name)
  );
  for (const [name, type] of [...CLIENT_FIELDS, ['client_clock_skew_ms', 'REAL']]) {
    if (!existing.has(name)) db.exec(`ALTER TABLE visitor_events ADD COLUMN ${name} ${type}`);
  }
}

app.use(express.json({ limit: '16kb' }));

let diagnosticsCache = null;
let diagnosticsCacheExpiresAt = 0;
let diagnosticsInFlight = null;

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
  const rawIp = req.ip;
  return rawIp ? rawIp.replace(/^::ffff:/, '') : '';
}

function isLocalIp(ip) {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    return (
      parts[0] === 10 ||
      parts[0] === 127 ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168)
    );
  }

  const normalized = ip.toLowerCase();
  return net.isIPv6(ip) && (
    normalized === '::1' ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    /^fe[89ab]/.test(normalized)
  );
}

async function getReverseDns(ip) {
  if (!isLocalIp(ip)) return null;

  try {
    const names = await dns.reverse(ip);
    return names[0] || null;
  } catch (error) {
    if (!['ENOTFOUND', 'ENODATA', 'ESERVFAIL', 'ETIMEOUT'].includes(error.code)) {
      console.error('Reverse DNS gagal:', error.message);
    }
    return null;
  }
}

async function getGatewayHost() {
  if (process.env.GATEWAY_HOST) return process.env.GATEWAY_HOST;

  try {
    const { stdout } = await execFileAsync('ip', ['route', 'show', 'default'], { timeout: 2000 });
    return stdout.match(/\bvia\s+([0-9a-f:.]+)/i)?.[1] || null;
  } catch (error) {
    console.error('Gateway tidak dapat dideteksi otomatis:', error.message);
    return null;
  }
}

async function pingHost(host) {
  if (!host) return { status: 'unknown', latency_ms: null };
  if (!net.isIP(host) && !/^[a-z0-9.-]+$/i.test(host)) {
    return { status: 'invalid_host', latency_ms: null };
  }

  try {
    const { stdout } = await execFileAsync(
      'ping',
      ['-n', '-c', '1', '-W', '2', '--', host],
      { timeout: 3000 }
    );
    const latency = stdout.match(/time[=<]([\d.]+)\s*ms/i)?.[1];
    return { status: 'up', latency_ms: latency ? Number(latency) : null };
  } catch (error) {
    if (error.code === 'ENOENT') {
      console.error('Perintah ping tidak tersedia di server.');
      return { status: 'unavailable', latency_ms: null };
    }
    return { status: 'down', latency_ms: null };
  }
}

async function getOfficePublicIp() {
  const url = process.env.PUBLIC_IP_URL || 'https://api.ipify.org?format=json';

  try {
    const { data } = await axios.get(url, { timeout: 5000 });
    const ip = typeof data === 'string' ? data.trim() : data.ip;
    return typeof ip === 'string' && net.isIP(ip) ? ip : null;
  } catch (error) {
    console.error('IP publik kantor tidak dapat diperoleh:', error.message);
    return null;
  }
}

async function getServerDiagnostics() {
  if (diagnosticsCache && Date.now() < diagnosticsCacheExpiresAt) {
    return diagnosticsCache;
  }
  if (diagnosticsInFlight) return diagnosticsInFlight;

  diagnosticsInFlight = (async () => {
    const gatewayHost = await getGatewayHost();
    const internetHost = process.env.INTERNET_CHECK_HOST || '8.8.8.8';
    const [gateway, internet, officePublicIp] = await Promise.all([
      pingHost(gatewayHost),
      pingHost(internetHost),
      getOfficePublicIp(),
    ]);

    const result = {
      gateway_status: gateway.status,
      gateway_latency_ms: gateway.latency_ms,
      internet_status: internet.status,
      internet_latency_ms: internet.latency_ms,
      office_public_ip: officePublicIp,
    };
    const inserted = db.prepare(`
      INSERT INTO server_checks (
        gateway_host, gateway_status, gateway_latency_ms,
        internet_host, internet_status, internet_latency_ms, office_public_ip
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      gatewayHost,
      gateway.status,
      gateway.latency_ms,
      internetHost,
      internet.status,
      internet.latency_ms,
      officePublicIp
    );

    diagnosticsCache = { ...result, check_id: Number(inserted.lastInsertRowid) };
    diagnosticsCacheExpiresAt = Date.now() + 60_000;
    return diagnosticsCache;
  })();

  try {
    return await diagnosticsInFlight;
  } finally {
    diagnosticsInFlight = null;
  }
}

function boundedString(value, maxLength = 256) {
  return typeof value === 'string' ? value.slice(0, maxLength) : null;
}

function finiteNumber(value, max = 1_000_000) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= max
    ? value
    : null;
}

function intInRange(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max ? value : null;
}

function boolToInt(value) {
  return typeof value === 'boolean' ? Number(value) : null;
}

// Selisih jam server - jam perangkat (ms). Positif = jam perangkat terlambat.
function clockSkewMs(clientEpochMs) {
  if (typeof clientEpochMs !== 'number' || !Number.isFinite(clientEpochMs)) return null;
  const skew = Date.now() - clientEpochMs;
  return Math.abs(skew) <= 10 * 365 * 24 * 3600 * 1000 ? skew : null;
}

const BASE_COLUMNS = [
  'visit_id', 'event_type', 'client_ip', 'reverse_dns', 'user_agent', 'os_name', 'browser_name',
  'device_type', 'platform_hint', 'effective_type', 'downlink_mbps', 'rtt_ms', 'is_online',
  'client_ping_ms', 'server_check_id', 'client_clock_skew_ms',
];
const ALL_COLUMNS = [...BASE_COLUMNS, ...CLIENT_FIELDS.map(([name]) => name)];
const insertVisitorEvent = db.prepare(`
  INSERT INTO visitor_events (${ALL_COLUMNS.join(', ')})
  VALUES (${ALL_COLUMNS.map(() => '?').join(', ')})
`);

app.get('/api/ping', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ sukses: true, timestamp: Date.now() });
});

// File dummy untuk tes kecepatan unduh lokal (perangkat -> server kantor).
// Isi acak agar tidak bisa dikompresi oleh proxy.
const DOWNLOAD_TEST_MAX_MB = 5;
const downloadTestBuffer = require('node:crypto').randomBytes(DOWNLOAD_TEST_MAX_MB * 1024 * 1024);

app.get('/api/download-test', (req, res) => {
  const mb = Math.min(Math.max(Number.parseInt(req.query.mb, 10) || 2, 1), DOWNLOAD_TEST_MAX_MB);
  res.set({
    'Cache-Control': 'no-store',
    'Content-Type': 'application/octet-stream',
    'Content-Encoding': 'identity',
  });
  res.end(downloadTestBuffer.subarray(0, mb * 1024 * 1024));
});

app.post('/api/visitor-events', async (req, res) => {
  const {
    visit_id: visitId,
    event_type: eventType,
    user_agent: userAgent,
    os_name: osName,
    browser_name: browserName,
    device_type: deviceType,
    platform_hint: platformHint,
    effective_type: effectiveType,
    downlink_mbps: downlinkMbps,
    rtt_ms: rttMs,
    is_online: isOnline,
    client_ping_ms: clientPingMs,
    client_epoch_ms: clientEpochMs,
  } = req.body || {};
  const body = req.body || {};
  const validEventTypes = [
    'page-load', 'online', 'offline', 'connection-change', 'ping-test',
    'download-test', 'orientation-change', 'battery-change',
  ];

  if (
    typeof visitId !== 'string' ||
    visitId.length > 80 ||
    !validEventTypes.includes(eventType)
  ) {
    return res.status(400).json({ sukses: false, pesan: 'Data event tidak valid.' });
  }

  try {
    const skew = clockSkewMs(clientEpochMs);
    const clientIp = getClientIp(req);
    const [reverseDns, server] = await Promise.all([
      getReverseDns(clientIp),
      getServerDiagnostics(),
    ]);
    insertVisitorEvent.run(
      visitId,
      eventType,
      clientIp || null,
      reverseDns,
      boundedString(userAgent, 1024),
      boundedString(osName, 100),
      boundedString(browserName, 100),
      boundedString(deviceType, 50),
      boundedString(platformHint, 100),
      boundedString(effectiveType, 30),
      finiteNumber(downlinkMbps),
      finiteNumber(rttMs),
      typeof isOnline === 'boolean' ? Number(isOnline) : null,
      finiteNumber(clientPingMs, 60_000),
      server.check_id,
      skew,
      ...CLIENT_FIELDS.map(([name, , sanitize]) => sanitize(body[name]))
    );

    return res.json({
      sukses: true,
      client_clock_skew_ms: skew,
      server: {
        gateway_status: server.gateway_status,
        gateway_latency_ms: server.gateway_latency_ms,
        internet_status: server.internet_status,
        internet_latency_ms: server.internet_latency_ms,
        office_public_ip: server.office_public_ip,
      },
    });
  } catch (error) {
    console.error('Data pengunjung gagal disimpan:', error.message);
    return res.status(500).json({ sukses: false, pesan: 'Data jaringan gagal disimpan.' });
  }
});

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

        html, body { min-height: 100%; }

        body {
          margin: 0;
          font-family: 'IBM Plex Sans', system-ui, sans-serif;
          color: var(--text);
          background:
            radial-gradient(60% 50% at 50% 0%, rgba(53, 211, 153, 0.10), transparent 70%),
            var(--bg);
          display: flex;
          align-items: flex-start;
          justify-content: center;
          padding: 24px;
          min-height: 100vh;
        }

        .panel {
          width: 100%;
          max-width: 520px;
          margin: auto;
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

        .section-title {
          margin: 26px 0 10px;
          font-size: 14px;
          font-weight: 600;
        }

        .notice {
          margin: 0 0 16px;
          color: var(--muted);
          font-size: 12px;
          line-height: 1.5;
        }

        .action {
          width: 100%;
          margin-top: 16px;
          padding: 11px 14px;
          border: 1px solid var(--border);
          border-radius: 4px;
          color: var(--text);
          background: #18212c;
          font: inherit;
          cursor: pointer;
        }

        .action:disabled { opacity: 0.6; cursor: wait; }

        .offline-banner {
          position: fixed;
          top: 0; left: 0; right: 0;
          padding: 10px 16px;
          background: var(--bad);
          color: #fff;
          font-size: 14px;
          font-weight: 600;
          text-align: center;
          z-index: 10;
        }
        .offline-banner[hidden] { display: none; }

        @media (prefers-reduced-motion: reduce) {
          .signal span, .signal.pulse span { animation: none !important; transition: none !important; }
        }
      </style>
    </head>
    <body>
      <div class="offline-banner" id="offline-banner" role="alert" hidden>
        Koneksi terputus — perangkat Anda sedang offline.
      </div>
      <main class="panel">
        <div class="signal pulse" id="signal">
          <span></span><span></span><span></span><span></span>
        </div>
        <h1>Status koneksi Wi-Fi Anda</h1>
        <p class="subtitle" id="subtitle">Mencari access point&hellip;</p>
        <div id="hasil"></div>
        <h2 class="section-title">Diagnostik koneksi</h2>
        <p class="notice">
          Untuk diagnostik internal, halaman ini otomatis menyimpan alamat IP, informasi browser/perangkat
          (layar, CPU/RAM, bahasa, zona waktu, baterai), performa muat halaman, status koneksi,
          kandidat jaringan WebRTC, dan hasil pemeriksaan server ke database lokal.
        </p>
        <div class="rows" id="browser-status"></div>
        <button class="action" id="ping-button" type="button">Cek ping ke server</button>
        <p class="message" id="ping-result" aria-live="polite">Ping belum dijalankan.</p>
        <button class="action" id="download-button" type="button">Tes kecepatan unduh ke server (2 MB)</button>
        <p class="message" id="download-result" aria-live="polite">Tes unduh belum dijalankan.</p>
        <div class="rows" id="server-status"></div>
        <h2 class="section-title">Perangkat &amp; browser</h2>
        <div class="rows" id="device-status"></div>
        <h2 class="section-title">Performa muat halaman</h2>
        <div class="rows" id="perf-status"></div>
        <h2 class="section-title">Konteks &amp; fitur</h2>
        <div class="rows" id="context-status"></div>
      </main>
      <script>
      const params = new URLSearchParams(window.location.search);
      const ipParam = params.get('ip') ? '?ip=' + encodeURIComponent(params.get('ip')) : '';

      const signalEl = document.getElementById('signal');
      const bars = signalEl.querySelectorAll('span');
      const subtitleEl = document.getElementById('subtitle');
      const hasilEl = document.getElementById('hasil');
      const browserStatusEl = document.getElementById('browser-status');
      const serverStatusEl = document.getElementById('server-status');
      const pingButton = document.getElementById('ping-button');
      const pingResultEl = document.getElementById('ping-result');
      const browserConnection = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      const visitId = typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : Date.now() + '-' + Math.random().toString(36).slice(2);

      function detectOs(userAgent, platform) {
        const source = (platform || '') + ' ' + userAgent;
        if (/Windows/i.test(source)) return 'Windows';
        if (/Android/i.test(source)) return 'Android';
        if (/iPhone|iPad|iPod|iOS/i.test(source)) return 'iOS';
        if (/Mac OS|Macintosh|macOS/i.test(source)) return 'macOS';
        if (/Linux/i.test(source)) return 'Linux';
        return 'Tidak diketahui';
      }

      function detectBrowser(userAgent, brands) {
        const brandNames = (brands || []).map(item => item.brand).join(' ');
        const source = brandNames + ' ' + userAgent;
        if (/Edg|Microsoft Edge/i.test(source)) return 'Microsoft Edge';
        if (/OPR|Opera/i.test(source)) return 'Opera';
        if (/Firefox/i.test(source)) return 'Firefox';
        if (/Chrome|Chromium/i.test(source)) return 'Chrome';
        if (/Safari/i.test(source)) return 'Safari';
        return 'Tidak diketahui';
      }

      function getDeviceType(userAgent, isMobile) {
        if (/iPad|Tablet/i.test(userAgent)) return 'Tablet';
        if (isMobile || /Mobi|iPhone|Android/i.test(userAgent)) return 'Mobile';
        return 'Desktop';
      }

      function connectionSnapshot() {
        const userAgent = navigator.userAgent || '';
        const hints = navigator.userAgentData;
        const platformHint = hints?.platform || navigator.platform || '';
        const effectiveType = browserConnection?.effectiveType || '';
        const connectionType = browserConnection?.type || effectiveType || 'Tidak tersedia';
        const downlink = Number.isFinite(browserConnection?.downlink)
          ? browserConnection.downlink + ' Mbps'
          : 'Tidak tersedia';
        const rtt = Number.isFinite(browserConnection?.rtt)
          ? browserConnection.rtt + ' ms'
          : 'Tidak tersedia';

        return {
          user_agent: userAgent,
          os_name: detectOs(userAgent, platformHint),
          browser_name: detectBrowser(userAgent, hints?.brands),
          device_type: getDeviceType(userAgent, hints?.mobile),
          platform_hint: platformHint,
          effective_type: effectiveType || browserConnection?.type || '',
          downlink_mbps: Number.isFinite(browserConnection?.downlink) ? browserConnection.downlink : null,
          rtt_ms: Number.isFinite(browserConnection?.rtt) ? browserConnection.rtt : null,
          is_online: navigator.onLine,
          display_connection: connectionType + ' · ' + downlink + ' · RTT ' + rtt
        };
      }

      const deviceStatusEl = document.getElementById('device-status');
      const perfStatusEl = document.getElementById('perf-status');
      const contextStatusEl = document.getElementById('context-status');
      const offlineBannerEl = document.getElementById('offline-banner');
      const downloadButton = document.getElementById('download-button');
      const downloadResultEl = document.getElementById('download-result');

      let batteryInfo = null;
      let webrtcCandidates = null;
      let lastDownload = null;
      let lastClockSkewMs = null;

      function round1(n) {
        return Math.round(n * 10) / 10;
      }

      function msOrNull(n) {
        return Number.isFinite(n) && n >= 0 ? round1(n) : null;
      }

      function deviceSnapshot() {
        let timeZone = null;
        try { timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone || null; } catch (e) {}
        return {
          screen_width: window.screen?.width ?? null,
          screen_height: window.screen?.height ?? null,
          pixel_ratio: Number.isFinite(window.devicePixelRatio) ? window.devicePixelRatio : null,
          cpu_cores: Number.isInteger(navigator.hardwareConcurrency) ? navigator.hardwareConcurrency : null,
          device_memory_gb: Number.isFinite(navigator.deviceMemory) ? navigator.deviceMemory : null,
          language: navigator.language || null,
          time_zone: timeZone,
          battery_level_pct: batteryInfo ? batteryInfo.level : null,
          battery_charging: batteryInfo ? batteryInfo.charging : null,
          screen_orientation: window.screen?.orientation?.type
            || (window.matchMedia('(orientation: portrait)').matches ? 'portrait' : 'landscape'),
          secure_context: window.isSecureContext,
          supports_websocket: 'WebSocket' in window,
          supports_service_worker: 'serviceWorker' in navigator,
          webrtc_candidates: webrtcCandidates,
          download_mbps: lastDownload ? lastDownload.mbps : null,
          download_bytes: lastDownload ? lastDownload.bytes : null
        };
      }

      function navTiming() {
        const nav = performance.getEntriesByType?.('navigation')?.[0];
        if (!nav) return {};
        const tls = nav.secureConnectionStart > 0 ? nav.connectEnd - nav.secureConnectionStart : null;
        const tcp = nav.connectEnd - nav.connectStart - (tls || 0);
        return {
          nav_dns_ms: msOrNull(nav.domainLookupEnd - nav.domainLookupStart),
          nav_tcp_ms: msOrNull(tcp),
          nav_tls_ms: tls == null ? null : msOrNull(tls),
          nav_ttfb_ms: msOrNull(nav.responseStart - nav.requestStart),
          nav_load_ms: nav.loadEventEnd > 0 ? msOrNull(nav.loadEventEnd - nav.startTime) : null
        };
      }

      function yesNo(value) {
        return value == null ? null : (value ? 'Ya' : 'Tidak');
      }

      function msText(value) {
        return value == null ? null : value + ' ms';
      }

      function renderExtraStatus() {
        const d = deviceSnapshot();
        const n = navTiming();
        let skewText = null;
        let skewClass = '';
        if (lastClockSkewMs != null) {
          const seconds = Math.round(lastClockSkewMs / 1000);
          skewText = Math.abs(seconds) <= 2 ? 'Sinkron (±' + Math.abs(seconds) + ' dtk)'
            : (seconds > 0 ? 'Terlambat ' : 'Terlalu cepat ') + Math.abs(seconds) + ' dtk';
          skewClass = Math.abs(seconds) > 60 ? 'bad' : (Math.abs(seconds) > 5 ? 'mid' : 'good');
        }
        renderRows(deviceStatusEl, [
          ['Resolusi layar', d.screen_width && d.screen_height
            ? d.screen_width + ' × ' + d.screen_height + ' @' + d.pixel_ratio + 'x' : null],
          ['Core CPU (logis)', d.cpu_cores],
          ['Perkiraan RAM', d.device_memory_gb == null ? 'Tidak tersedia (bukan Chromium)' : d.device_memory_gb + ' GB'],
          ['Bahasa', d.language],
          ['Zona waktu', d.time_zone],
          ['Jam perangkat vs server', skewText, skewClass],
          ['Baterai', batteryInfo
            ? d.battery_level_pct + '%' + (d.battery_charging ? ' · mengisi daya' : ' · tidak mengisi')
            : 'Tidak tersedia',
            batteryInfo && !batteryInfo.charging && batteryInfo.level <= 20 ? 'bad' : '']
        ]);
        renderRows(perfStatusEl, [
          ['DNS lookup', msText(n.nav_dns_ms)],
          ['TCP handshake', msText(n.nav_tcp_ms)],
          ['TLS/SSL handshake', n.nav_tls_ms == null ? 'Tidak ada (HTTP)' : msText(n.nav_tls_ms)],
          ['Waktu ke byte pertama', msText(n.nav_ttfb_ms)],
          ['Total muat halaman', msText(n.nav_load_ms)]
        ]);
        renderRows(contextStatusEl, [
          ['Orientasi layar', d.screen_orientation],
          ['Konteks aman (HTTPS)', yesNo(d.secure_context), d.secure_context ? 'good' : 'mid'],
          ['WebSocket', yesNo(d.supports_websocket)],
          ['Service Worker', yesNo(d.supports_service_worker)],
          ['Kandidat jaringan WebRTC', webrtcCandidates == null ? 'Mendeteksi…' : webrtcCandidates]
        ]);
      }

      async function initBattery() {
        if (typeof navigator.getBattery !== 'function') return;
        try {
          const battery = await navigator.getBattery();
          const update = () => {
            batteryInfo = { level: round1(battery.level * 100), charging: battery.charging };
            renderExtraStatus();
          };
          update();
          battery.addEventListener('levelchange', update);
          battery.addEventListener('chargingchange', () => {
            update();
            recordVisitorEvent('battery-change').catch(error => console.error('Pencatatan baterai gagal:', error));
          });
        } catch (error) {
          console.warn('Battery API tidak tersedia:', error);
        }
      }

      // Kandidat ICE lokal. Browser modern biasanya menyamarkan IP lokal sebagai *.local (mDNS).
      async function gatherWebrtcCandidates() {
        if (typeof window.RTCPeerConnection !== 'function') return 'Tidak didukung';
        const found = new Set();
        let pc;
        try {
          pc = new RTCPeerConnection({ iceServers: [] });
          pc.createDataChannel('probe');
          pc.onicecandidate = event => {
            const parts = event.candidate?.candidate?.split(' ') || [];
            if (parts[4]) found.add(parts[4] + (parts[7] ? ' (' + parts[7] + ')' : ''));
          };
          await pc.setLocalDescription(await pc.createOffer());
          await new Promise(resolve => {
            const timer = setTimeout(resolve, 1500);
            pc.onicegatheringstatechange = () => {
              if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); }
            };
          });
        } catch (error) {
          console.warn('WebRTC gagal:', error);
        } finally {
          pc?.close();
        }
        return found.size ? Array.from(found).join(', ') : 'Tidak ada kandidat';
      }

      function renderRows(container, entries) {
        container.replaceChildren();
        entries.forEach(([label, value, valueClass]) => {
          const item = document.createElement('div');
          const labelEl = document.createElement('span');
          const valueEl = document.createElement('span');
          item.className = 'row';
          labelEl.className = 'label';
          valueEl.className = 'value' + (valueClass ? ' ' + valueClass : '');
          labelEl.textContent = label;
          valueEl.textContent = value == null || value === '' ? 'Tidak tersedia' : String(value);
          item.append(labelEl, valueEl);
          container.append(item);
        });
      }

      function renderBrowserStatus() {
        const info = connectionSnapshot();
        offlineBannerEl.hidden = info.is_online;
        renderRows(browserStatusEl, [
          ['Sistem operasi', info.os_name],
          ['Browser / perangkat', info.browser_name + ' · ' + info.device_type],
          ['Status online', info.is_online ? 'Online' : 'Offline', info.is_online ? 'good' : 'bad'],
          ['Koneksi browser', info.display_connection]
        ]);
      }

      function renderServerStatus(server) {
        if (!server) return;
        renderRows(serverStatusEl, [
          ['Gateway kantor', server.gateway_status + (server.gateway_latency_ms == null ? '' : ' · ' + server.gateway_latency_ms + ' ms')],
          ['Internet (8.8.8.8)', server.internet_status + (server.internet_latency_ms == null ? '' : ' · ' + server.internet_latency_ms + ' ms')],
          ['IP publik kantor', server.office_public_ip || 'Tidak tersedia']
        ]);
      }

      async function recordVisitorEvent(eventType, clientPingMs) {
        const info = connectionSnapshot();
        const response = await fetch('/api/visitor-events', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            visit_id: visitId,
            event_type: eventType,
            user_agent: info.user_agent,
            os_name: info.os_name,
            browser_name: info.browser_name,
            device_type: info.device_type,
            platform_hint: info.platform_hint,
            effective_type: info.effective_type,
            downlink_mbps: info.downlink_mbps,
            rtt_ms: info.rtt_ms,
            is_online: info.is_online,
            client_ping_ms: clientPingMs,
            client_epoch_ms: Date.now(),
            ...deviceSnapshot(),
            ...navTiming()
          })
        });
        if (!response.ok) throw new Error('Gagal mengirim data diagnostik.');
        const result = await response.json();
        if (!result.sukses) throw new Error(result.pesan || 'Data diagnostik gagal disimpan.');
        if (result.client_clock_skew_ms != null) lastClockSkewMs = result.client_clock_skew_ms;
        renderServerStatus(result.server);
        renderExtraStatus();
      }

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

      renderBrowserStatus();
      renderExtraStatus();

      // Tunggu halaman selesai dimuat (agar Navigation Timing lengkap), baterai, dan WebRTC.
      const pageLoaded = document.readyState === 'complete'
        ? Promise.resolve()
        : new Promise(resolve => window.addEventListener('load', resolve, { once: true }));
      Promise.all([
        pageLoaded.then(() => new Promise(resolve => setTimeout(resolve, 0))),
        initBattery(),
        gatherWebrtcCandidates().then(result => { webrtcCandidates = result; })
      ])
        .then(() => {
          renderExtraStatus();
          return recordVisitorEvent('page-load');
        })
        .catch(error => {
          console.error('Pencatatan diagnostik gagal:', error);
          serverStatusEl.textContent = 'Data diagnostik belum dapat disimpan.';
        });

      window.screen?.orientation?.addEventListener('change', () => {
        renderExtraStatus();
        recordVisitorEvent('orientation-change').catch(error => console.error('Pencatatan orientasi gagal:', error));
      });

      downloadButton.addEventListener('click', async () => {
        downloadButton.disabled = true;
        downloadResultEl.textContent = 'Mengunduh file uji...';
        try {
          const startedAt = performance.now();
          const response = await fetch('/api/download-test?mb=2&t=' + Date.now(), { cache: 'no-store' });
          if (!response.ok) throw new Error('Server mengembalikan status ' + response.status);
          const data = await response.arrayBuffer();
          const seconds = (performance.now() - startedAt) / 1000;
          const mbps = round1((data.byteLength * 8) / seconds / 1e6);
          lastDownload = { mbps, bytes: data.byteLength };
          downloadResultEl.textContent = 'Kecepatan unduh ke server kantor: ' + mbps + ' Mbps (' +
            round1(data.byteLength / 1048576) + ' MB dalam ' + round1(seconds) + ' dtk)';
          await recordVisitorEvent('download-test');
        } catch (error) {
          downloadResultEl.textContent = 'Tes unduh gagal: ' + error.message;
        } finally {
          downloadButton.disabled = false;
        }
      });

      window.addEventListener('online', () => {
        renderBrowserStatus();
        recordVisitorEvent('online').catch(error => console.error('Pencatatan status online gagal:', error));
      });
      window.addEventListener('offline', () => {
        renderBrowserStatus();
        recordVisitorEvent('offline').catch(error => console.error('Pencatatan status offline gagal:', error));
      });
      browserConnection?.addEventListener('change', () => {
        renderBrowserStatus();
        recordVisitorEvent('connection-change').catch(error => console.error('Pencatatan perubahan koneksi gagal:', error));
      });
      pingButton.addEventListener('click', async () => {
        pingButton.disabled = true;
        pingResultEl.textContent = 'Mengukur ping...';
        const startedAt = performance.now();
        try {
          const response = await fetch('/api/ping', { cache: 'no-store' });
          if (!response.ok) throw new Error('Server mengembalikan status ' + response.status);
          await response.json();
          const pingMs = Math.round((performance.now() - startedAt) * 10) / 10;
          pingResultEl.textContent = 'Ping browser ke server: ' + pingMs + ' ms';
          await recordVisitorEvent('ping-test', pingMs);
        } catch (error) {
          pingResultEl.textContent = 'Tes ping gagal: ' + error.message;
        } finally {
          pingButton.disabled = false;
        }
      });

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

