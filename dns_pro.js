const dgram = require('dgram');
const http = require('http');
const fs = require('fs');
const path = require('path');
const https = require('https');
const { execSync } = require('child_process');

const LISTEN_IP = '192.168.137.1';
const DNS_PORT = 53;
const WEB_PORT = 8080;
const UPSTREAM = '8.8.8.8';

const TXT_REPORT = path.join(__dirname, 'bao_cao_mang_pro.txt');
const CSV_REPORT = path.join(__dirname, 'du_lieu_dns.csv');

// Danh sách từ khóa chặn mặc định (Quảng cáo & Tracking telemetry)
const blacklist = new Set([
  'firebaselogging.googleapis.com',
  'log.api.zaloapp.com',
  'app-measurement.com',
  'googleadservices.com',
  'doubleclick.net',
  'ads.facebook.com',
  'analytics.tiktok.com'
]);

const server = dgram.createSocket('udp4');
const upstreamSocket = dgram.createSocket('udp4');

const pending = new Map();
const devices = new Map();
const dnsCache = new Map(); // Cache: "domain|qtype" -> { buffer, ips, expiresAt }
const logs = [];
let saveTimer = null;

// Khởi tạo header cho file CSV nếu chưa tồn tại
if (!fs.existsSync(CSV_REPORT)) {
  fs.writeFileSync(
    CSV_REPORT,
    '\uFEFFThoi_Gian,IP_Thiet_Bi,Hang,Loai_Ban_Ghi,Ten_Mien,IP_Dich,Trang_Thai,Ung_Dung,Canh_Bao\r\n',
    'utf8'
  );
}

function getTimestamp() {
  return new Date().toLocaleString('vi-VN', { hour12: false });
}

function getMacFromArp(ip) {
  try {
    const out = execSync(`arp -a ${ip}`, { encoding: 'utf8' });
    const match = out.match(/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i);
    return match ? match[0].toUpperCase().replace(/-/g, ':') : 'Chưa xác định';
  } catch {
    return 'Chưa xác định';
  }
}

function isRandomizedMac(mac) {
  if (!mac || mac === 'Chưa xác định') return false;
  return ['2', '6', 'A', 'E'].includes(mac[1].toUpperCase());
}

function lookupMacVendor(mac, device) {
  if (!mac || mac === 'Chưa xác định' || isRandomizedMac(mac)) return;
  const req = https.get(`https://api.macvendors.com/${encodeURIComponent(mac)}`, (res) => {
    let data = '';
    res.on('data', chunk => (data += chunk));
    res.on('end', () => {
      if (res.statusCode === 200 && data && !data.includes('Not Found')) {
        device.brand = data.trim();
        scheduleSave();
      }
    });
  });
  req.setTimeout(5000, () => req.destroy());
  req.on('error', () => {});
}

// Bóc tách câu hỏi DNS (Tên miền, Loại bản ghi, vị trí kết thúc phần Question)
function parseQuestion(msg) {
  let i = 12;
  const labels = [];
  while (i < msg.length && msg[i] !== 0) {
    const len = msg[i];
    if (i + 1 + len > msg.length) break;
    labels.push(msg.toString('ascii', i + 1, i + 1 + len));
    i += len + 1;
  }
  const qname = labels.join('.');
  const qtypeCode = i + 3 <= msg.length ? msg.readUInt16BE(i + 1) : 1;
  const questionEnd = Math.min(i + 5, msg.length);

  const typeMap = {
    1: 'A (IPv4)',
    28: 'AAAA (IPv6)',
    5: 'CNAME',
    12: 'PTR',
    15: 'MX',
    16: 'TXT',
    65: 'HTTPS'
  };

  return {
    qname,
    qtypeCode,
    qtypeName: typeMap[qtypeCode] || `TYPE-${qtypeCode}`,
    questionEnd
  };
}

// Bóc tách danh sách IP đích từ gói tin phản hồi của 8.8.8.8
function parseAnswerIPs(msg) {
  const ips = [];
  if (msg.length < 12) return ips;

  const qdcount = msg.readUInt16BE(4);
  const ancount = msg.readUInt16BE(6);
  let pos = 12;

  // Bỏ qua phần Question
  for (let q = 0; q < qdcount; q++) {
    while (pos < msg.length && msg[pos] !== 0) {
      if ((msg[pos] & 0xc0) === 0xc0) {
        pos += 2;
        break;
      }
      pos += msg[pos] + 1;
    }
    if (pos < msg.length && msg[pos] === 0) pos += 1;
    pos += 4;
  }

  // Đọc các bản ghi Answer
  for (let a = 0; a < ancount; a++) {
    if (pos >= msg.length) break;
    if ((msg[pos] & 0xc0) === 0xc0) {
      pos += 2;
    } else {
      while (pos < msg.length && msg[pos] !== 0) pos += msg[pos] + 1;
      pos += 1;
    }

    if (pos + 10 > msg.length) break;
    const type = msg.readUInt16BE(pos);
    const rdlength = msg.readUInt16BE(pos + 8);
    pos += 10;

    if (pos + rdlength > msg.length) break;

    if (type === 1 && rdlength === 4) {
      ips.push(`${msg[pos]}.${msg[pos + 1]}.${msg[pos + 2]}.${msg[pos + 3]}`);
    } else if (type === 28 && rdlength === 16) {
      const parts = [];
      for (let k = 0; k < 16; k += 2) {
        parts.push(msg.readUInt16BE(pos + k).toString(16));
      }
      ips.push(parts.join(':'));
    }
    pos += rdlength;
  }

  return ips;
}

// Tạo gói tin DNS Sinkhole trả về IP 0.0.0.0 để chặn tên miền
function buildSinkholeResponse(queryMsg, questionEnd, qtypeCode) {
  const qSection = queryMsg.subarray(12, questionEnd);
  const isTypeA = qtypeCode === 1;

  const header = Buffer.alloc(12);
  queryMsg.copy(header, 0, 0, 2); // Giữ nguyên Transaction ID
  header.writeUInt16BE(0x8180, 2); // Standard response, No error
  header.writeUInt16BE(1, 4);      // QDCOUNT = 1
  header.writeUInt16BE(isTypeA ? 1 : 0, 6); // ANCOUNT = 1 nếu là IPv4

  if (!isTypeA) {
    return Buffer.concat([header, qSection]);
  }

  const answer = Buffer.alloc(16);
  answer.writeUInt16BE(0xc00c, 0); // Pointer trỏ về QNAME ở offset 12
  answer.writeUInt16BE(1, 2);      // TYPE A
  answer.writeUInt16BE(1, 4);      // CLASS IN
  answer.writeUInt32BE(60, 6);     // TTL 60 giây
  answer.writeUInt16BE(4, 10);     // RDLENGTH = 4 bytes
  // Bytes 12..15 mặc định là 0.0.0.0

  return Buffer.concat([header, qSection, answer]);
}

function isDomainBlocked(domain) {
  const d = domain.toLowerCase();
  for (const rule of blacklist) {
    if (d === rule || d.endsWith('.' + rule) || d.includes(rule)) {
      return true;
    }
  }
  return false;
}

function analyzeDomain(domain, device) {
  const d = domain.toLowerCase();

  if (/samsung|ospserver|knox|bixby/.test(d)) {
    device.brand = 'Samsung';
    device.os = 'Android';
  } else if (/apple|icloud|mzstatic/.test(d)) {
    device.brand = 'Apple (iPhone/iPad)';
    device.os = 'iOS / iPadOS';
  } else if (/xiaomi|miui/.test(d)) {
    device.brand = 'Xiaomi / Redmi / POCO';
    device.os = 'Android (HyperOS / MIUI)';
  } else if (/heytap|coloros|oppomobile|realme/.test(d)) {
    device.brand = 'OPPO / Realme';
    device.os = 'Android (ColorOS)';
  } else if (/vivo/.test(d)) {
    device.brand = 'Vivo';
    device.os = 'Android';
  } else if (/miwifi|komect/.test(d)) {
    device.brand = 'Router / Thiết bị mạng (Xiaomi / CMCC)';
    device.os = 'Firmware Router';
  } else if (/android|googleapis|gstatic/.test(d) && device.os === 'Đang nhận diện...') {
    device.os = 'Android';
  }

  let app = 'Khác / Trình duyệt';
  if (/zaloapp|zdn\.vn/.test(d)) app = 'Zalo';
  else if (/facebook|fbcdn|instagram/.test(d)) app = 'Facebook / Meta';
  else if (/youtube|ytimg|googlevideo/.test(d)) app = 'YouTube';
  else if (/tiktok|byteoversea/.test(d)) app = 'TikTok';
  else if (/googleapis|google|gstatic/.test(d)) app = 'Google / Hệ thống';
  else if (/miwifi|komect/.test(d)) app = 'Quản lý Router';

  device.apps.add(app);
  return app;
}

function getOrCreateDevice(ip) {
  let device = devices.get(ip);
  if (!device) {
    const now = getTimestamp();
    const mac = getMacFromArp(ip);
    const randomized = isRandomizedMac(mac);
    device = {
      ip,
      mac,
      macType: randomized ? 'MAC ngẫu nhiên' : 'MAC phần cứng gốc',
      brand: randomized ? 'Đang dò qua tên miền...' : 'Đang tra cứu...',
      os: 'Đang nhận diện...',
      firstSeen: now,
      lastSeen: now,
      totalQueries: 0,
      blockedQueries: 0,
      recentTimestamps: [],
      apps: new Set(),
      domainCounts: new Map(),
      alerts: []
    };
    devices.set(ip, device);
    lookupMacVendor(mac, device);
  }
  return device;
}

function recordEvent(ip, qname, qtypeName, resolvedIPs, status) {
  const nowStr = getTimestamp();
  const nowMs = Date.now();
  const hour = new Date().getHours();
  const device = getOrCreateDevice(ip);

  device.lastSeen = nowStr;
  device.totalQueries += 1;
  if (status === 'BLOCKED') device.blockedQueries += 1;
  device.domainCounts.set(qname, (device.domainCounts.get(qname) || 0) + 1);

  const app = analyzeDomain(qname, device);

  // Phát hiện bất thường: Tần suất cao (>25 req/10s) hoặc chạy ngầm ban đêm (0h - 5h30)
  device.recentTimestamps.push(nowMs);
  device.recentTimestamps = device.recentTimestamps.filter(t => nowMs - t <= 10000);

  const alertFlags = [];
  if (device.recentTimestamps.length > 25) {
    alertFlags.push('TẦN SUẤT CAO');
  }
  if (hour >= 0 && hour <= 5) {
    alertFlags.push('CHẠY NGẦM ĐÊM');
  }

  const alertText = alertFlags.length ? alertFlags.join(' + ') : 'Bình thường';
  if (alertFlags.length && device.alerts.length < 30) {
    device.alerts.push(`[${nowStr}] ${alertText}: ${qname} (${app})`);
  }

  const ipDestText = resolvedIPs.length ? resolvedIPs.join('; ') : (status === 'BLOCKED' ? '0.0.0.0 (Đã chặn)' : 'N/A');
  const logEntry = {
    time: nowStr,
    ip,
    brand: device.brand,
    qtype: qtypeName,
    domain: qname,
    destIP: ipDestText,
    status,
    app,
    alert: alertText
  };

  logs.push(logEntry);
  if (logs.length > 2000) logs.shift(); // Giữ tối đa 2000 dòng trên RAM

  // Ghi nối trực tiếp vào file CSV
  const csvRow = `"${nowStr}","${ip}","${device.brand}","${qtypeName}","${qname}","${ipDestText}","${status}","${app}","${alertText}"\r\n`;
  fs.appendFile(CSV_REPORT, csvRow, () => {});

  scheduleSave();
}

function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    writeTxtReport();
  }, 2500);
}

function writeTxtReport() {
  const lines = [];
  lines.push('================================================================================');
  lines.push('        BÁO CÁO PHÂN TÍCH MẠNG CHUYÊN SÂU (DNS FIREWALL & TELEMETRY)');
  lines.push(`        Cập nhật lúc: ${getTimestamp()} | Web Dashboard: http://localhost:${WEB_PORT}`);
  lines.push('================================================================================\n');

  lines.push('1. HỒ SƠ CHI TIẾT TỪNG THIẾT BỊ:');
  lines.push('--------------------------------------------------------------------------------');

  for (const dev of devices.values()) {
    const topDomains = [...dev.domainCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 7)
      .map(([dom, count]) => `${dom} (${count})`)
      .join(', ');

    lines.push(`• IP Thiết bị      : ${dev.ip}`);
    lines.push(`  Hãng / Loại      : ${dev.brand} (${dev.os})`);
    lines.push(`  Địa chỉ MAC      : ${dev.mac} [${dev.macType}]`);
    lines.push(`  Thời gian        : ${dev.firstSeen} -> ${dev.lastSeen}`);
    lines.push(`  Thống kê gói tin : Tổng ${dev.totalQueries} | Đã chặn ${dev.blockedQueries} quảng cáo/tracker`);
    lines.push(`  Ứng dụng nhận ra : ${[...dev.apps].join(', ')}`);
    lines.push(`  Top tên miền     : ${topDomains}`);
    if (dev.alerts.length) {
      lines.push(`  Cảnh báo ngầm    : ${dev.alerts.slice(-3).join(' | ')}`);
    }
    lines.push('--------------------------------------------------------------------------------');
  }

  lines.push('\n2. NHẬT KÝ TRUY VẤN KÈM IP ĐÍCH & TRẠNG THÁI (100 DÒNG GẦN NHẤT):');
  lines.push('--------------------------------------------------------------------------------');
  for (const item of logs.slice(-100)) {
    lines.push(`[${item.time}] [${item.status}] ${item.ip} -> ${item.domain} (${item.qtype}) => IP: ${item.destIP} | App: ${item.app}`);
  }

  fs.writeFileSync(TXT_REPORT, '\uFEFF' + lines.join('\r\n'), 'utf8');
}

// Xử lý gói tin DNS đến từ Router/Điện thoại
server.on('message', (msg, rinfo) => {
  const id = msg.readUInt16BE(0);
  const { qname, qtypeCode, qtypeName, questionEnd } = parseQuestion(msg);
  if (!qname) return;

  // 1. Kiểm tra danh sách chặn (DNS Sinkhole)
  if (isDomainBlocked(qname)) {
    const sinkholeResp = buildSinkholeResponse(msg, questionEnd, qtypeCode);
    server.send(sinkholeResp, rinfo.port, rinfo.address);
    console.log(`[BLOCKED] ${rinfo.address} -> ${qname} (${qtypeName})`);
    recordEvent(rinfo.address, qname, qtypeName, ['0.0.0.0'], 'BLOCKED');
    return;
  }

  // 2. Kiểm tra bộ nhớ đệm (Cache)
  const cacheKey = `${qname}|${qtypeCode}`;
  const cached = dnsCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    const respBuf = Buffer.from(cached.buffer);
    respBuf.writeUInt16BE(id, 0); // Gắn lại đúng Transaction ID của client
    server.send(respBuf, rinfo.port, rinfo.address);
    recordEvent(rinfo.address, qname, qtypeName, cached.ips, 'CACHE');
    return;
  }

  // 3. Chuyển tiếp lên 8.8.8.8
  pending.set(id, { rinfo, qname, qtypeName, cacheKey });
  upstreamSocket.send(msg, 53, UPSTREAM);
});

// Nhận phản hồi từ 8.8.8.8
upstreamSocket.on('message', (msg) => {
  const id = msg.readUInt16BE(0);
  const reqInfo = pending.get(id);
  if (!reqInfo) return;

  pending.delete(id);
  const { rinfo, qname, qtypeName, cacheKey } = reqInfo;
  const resolvedIPs = parseAnswerIPs(msg);

  // Lưu vào Cache trong 60 giây
  dnsCache.set(cacheKey, {
    buffer: Buffer.from(msg),
    ips: resolvedIPs,
    expiresAt: Date.now() + 60000
  });

  server.send(msg, rinfo.port, rinfo.address);
  console.log(`[ALLOW]   ${rinfo.address} -> ${qname} (${qtypeName}) => ${resolvedIPs.join(', ') || 'No IP'}`);
  recordEvent(rinfo.address, qname, qtypeName, resolvedIPs, 'ALLOW');
});

server.on('error', e => console.log('Lỗi DNS Server:', e.message));

// Tạo Web Dashboard trực quan chạy tại http://localhost:8080
const webServer = http.createServer((req, res) => {
  const urlObj = new URL(req.url, `http://localhost:${WEB_PORT}`);

  // API thêm/xóa tên miền chặn
  if (urlObj.pathname === '/api/block' && urlObj.searchParams.get('domain')) {
    blacklist.add(urlObj.searchParams.get('domain').trim().toLowerCase());
    res.writeHead(302, { Location: '/' });
    return res.end();
  }
  if (urlObj.pathname === '/api/unblock' && urlObj.searchParams.get('domain')) {
    blacklist.delete(urlObj.searchParams.get('domain').trim().toLowerCase());
    res.writeHead(302, { Location: '/' });
    return res.end();
  }

  // Giao diện HTML Dashboard
  const deviceCards = [...devices.values()].map(d => `
    <div class="card">
      <h3>${d.brand} <span class="badge">${d.ip}</span></h3>
      <p><b>HĐH:</b> ${d.os} | <b>MAC:</b> ${d.mac} (${d.macType})</p>
      <p><b>Truy vấn:</b> ${d.totalQueries} | <b>Đã chặn:</b> <span style="color:#ff6b6b">${d.blockedQueries}</span></p>
      <p><b>Ứng dụng:</b> ${[...d.apps].join(', ')}</p>
    </div>
  `).join('');

  const logRows = logs.slice(-40).reverse().map(l => `
    <tr class="${l.status === 'BLOCKED' ? 'blocked' : ''}">
      <td>${l.time}</td>
      <td>${l.ip}</td>
      <td><b>${l.status}</b></td>
      <td>${l.domain}</td>
      <td>${l.qtype}</td>
      <td>${l.destIP}</td>
      <td>${l.app}</td>
    </tr>
  `).join('');

  const blockTags = [...blacklist].map(b => `
    <span class="tag">${b} <a href="/api/unblock?domain=${encodeURIComponent(b)}">×</a></span>
  `).join(' ');

  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`
    <!DOCTYPE html>
    <html lang="vi">
    <head>
      <meta charset="utf-8">
      <meta http-equiv="refresh" content="4">
      <title>DNS Pro Monitor</title>
      <style>
        body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 20px; }
        h1, h2 { color: #38bdf8; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 15px; margin-bottom: 20px; }
        .card { background: #1e293b; padding: 15px; border-radius: 8px; border: 1px solid #334155; }
        .badge { background: #0284c7; padding: 2px 8px; border-radius: 12px; font-size: 0.85em; }
        table { width: 100%; border-collapse: collapse; background: #1e293b; font-size: 0.9em; }
        th, td { padding: 8px 10px; border-bottom: 1px solid #334155; text-align: left; }
        th { background: #0284c7; color: white; }
        tr.blocked { background: #450a0a; color: #fca5a5; }
        .tag { display: inline-block; background: #334155; padding: 4px 8px; border-radius: 4px; margin: 3px; }
        .tag a { color: #f87171; text-decoration: none; font-weight: bold; margin-left: 5px; }
        input { padding: 6px 10px; border-radius: 4px; border: none; width: 250px; }
        button { padding: 6px 12px; background: #ef4444; color: white; border: none; border-radius: 4px; cursor: pointer; }
      </style>
    </head>
    <body>
      <h1>DNS Firewall & Network Monitor (Tự động làm mới 4s)</h1>
      <div class="grid">${deviceCards || '<p>Đang chờ thiết bị gửi truy vấn...</p>'}</div>

      <div class="card" style="margin-bottom:20px">
        <h2>Bộ lọc chặn tên miền (DNS Sinkhole)</h2>
        <form action="/api/block" method="GET" style="margin-bottom:10px">
          <input type="text" name="domain" placeholder="Nhập tên miền muốn chặn (vd: tiktok.com)" required>
          <button type="submit">Chặn ngay</button>
        </form>
        <div>${blockTags}</div>
      </div>

      <h2>Nhật ký truy vấn trực tiếp (40 gói gần nhất)</h2>
      <table>
        <thead>
          <tr><th>Thời gian</th><th>IP Nguồn</th><th>Trạng thái</th><th>Tên miền</th><th>Loại</th><th>IP Đích</th><th>Ứng dụng</th></tr>
        </thead>
        <tbody>${logRows}</tbody>
      </table>
    </body>
    </html>
  `);
});

process.on('SIGINT', () => {
  writeTxtReport();
  console.log('\nĐã lưu báo cáo cuối cùng vào:', TXT_REPORT);
  process.exit(0);
});

server.bind(DNS_PORT, LISTEN_IP, () => {
  console.log(`=========================================================`);
  console.log(`1. DNS Firewall đang chạy tại : ${LISTEN_IP}:${DNS_PORT}`);
  console.log(`2. Mở trình duyệt xem trực tiếp: http://localhost:${WEB_PORT}`);
  console.log(`3. Xuất báo cáo tự động ra   : bao_cao_mang_pro.txt & .csv`);
  console.log(`=========================================================`);
});

webServer.listen(WEB_PORT);