const dgram = require('dgram');
const fs = require('fs');
const path = require('path');
const https = require('https');
const { execSync } = require('child_process');

const UPSTREAM = '8.8.8.8';
const OUTPUT_FILE = path.join(__dirname, 'thong_tin_thiet_bi.txt');

const server = dgram.createSocket('udp4');
const upstreamSocket = dgram.createSocket('udp4');
const pending = new Map();
const devices = new Map();
const logs = [];
let saveTimer = null;

// Định dạng thời gian chuẩn Việt Nam
function getTimestamp() {
  return new Date().toLocaleString('vi-VN', { hour12: false });
}

// Lấy địa chỉ MAC từ bảng ARP của Windows theo IP
function getMacFromArp(ip) {
  try {
    const out = execSync(`arp -a ${ip}`, { encoding: 'utf8' });
    const match = out.match(/([0-9a-f]{2}[:-]){5}[0-9a-f]{2}/i);
    return match ? match[0].toUpperCase().replace(/-/g, ':') : 'Chưa xác định';
  } catch {
    return 'Chưa xác định';
  }
}

// Kiểm tra điện thoại có đang bật tính năng ẩn MAC ngẫu nhiên không
function isRandomizedMac(mac) {
  if (!mac || mac === 'Chưa xác định') return false;
  return ['2', '6', 'A', 'E'].includes(mac[1].toUpperCase());
}

// Tra cứu hãng sản xuất từ 3 byte đầu của MAC (OUI)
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

// Nhận diện hãng điện thoại, hệ điều hành & ứng dụng qua tên miền
function analyzeDomain(domain, device) {
  const d = domain.toLowerCase();

  // Nhận diện hãng & hệ điều hành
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

  // Phân loại ứng dụng / dịch vụ
  let app = 'Khác / Trình duyệt';
  if (/zaloapp|zdn\.vn/.test(d)) app = 'Zalo';
  else if (/facebook|fbcdn|instagram/.test(d)) app = 'Facebook / Meta';
  else if (/youtube|ytimg|googlevideo/.test(d)) app = 'YouTube';
  else if (/tiktok|byteoversea/.test(d)) app = 'TikTok';
  else if (/googleapis|google|gstatic/.test(d)) app = 'Google / Dịch vụ hệ thống';
  else if (/miwifi|komect/.test(d)) app = 'Hệ thống quản lý Router';

  device.apps.add(app);
  return app;
}

// Khởi tạo hoặc cập nhật hồ sơ thiết bị
function trackDevice(ip, domain) {
  const now = getTimestamp();
  let device = devices.get(ip);

  if (!device) {
    const mac = getMacFromArp(ip);
    const randomized = isRandomizedMac(mac);
    device = {
      ip,
      mac,
      macType: randomized ? 'MAC ngẫu nhiên (Bật bảo mật Wi-Fi)' : 'MAC phần cứng gốc',
      brand: randomized ? 'Đang dò qua tên miền...' : 'Đang tra cứu hãng...',
      os: 'Đang nhận diện...',
      firstSeen: now,
      lastSeen: now,
      totalQueries: 0,
      apps: new Set(),
      domainCounts: new Map()
    };
    devices.set(ip, device);
    lookupMacVendor(mac, device);
  }

  device.lastSeen = now;
  device.totalQueries += 1;
  device.domainCounts.set(domain, (device.domainCounts.get(domain) || 0) + 1);

  const app = analyzeDomain(domain, device);
  logs.push(`[${now}] | IP: ${ip} | Hãng: ${device.brand} | App: ${app} | Domain: ${domain}`);
  scheduleSave();
}

// Ghi ra file .txt (gom mỗi 2 giây ghi 1 lần để không làm chậm mạng)
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    writeReportFile();
  }, 2000);
}

function writeReportFile() {
  const lines = [];
  lines.push('====================================================================');
  lines.push('       BÁO CÁO THIẾT BỊ & NHẬT KÝ TRUY CẬP MẠNG (DNS LOG)');
  lines.push(`       Cập nhật lần cuối: ${getTimestamp()}`);
  lines.push('====================================================================\n');

  lines.push('1. THÔNG TIN CÁC THIẾT BỊ TRONG MẠNG:');
  lines.push('--------------------------------------------------------------------');

  for (const dev of devices.values()) {
    const topDomains = [...dev.domainCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([dom, count]) => `${dom} (${count} lần)`)
      .join(', ');

    lines.push(`• Địa chỉ IP      : ${dev.ip}`);
    lines.push(`  Hãng / Thiết bị : ${dev.brand}`);
    lines.push(`  Hệ điều hành    : ${dev.os}`);
    lines.push(`  Địa chỉ MAC     : ${dev.mac} [${dev.macType}]`);
    lines.push(`  Hoạt động       : Từ ${dev.firstSeen} đến ${dev.lastSeen}`);
    lines.push(`  Tổng truy vấn   : ${dev.totalQueries} gói tin`);
    lines.push(`  Ứng dụng/Dịch vụ: ${[...dev.apps].join(', ')}`);
    lines.push(`  Top tên miền    : ${topDomains}`);
    lines.push('--------------------------------------------------------------------');
  }

  lines.push('\n2. NHẬT KÝ TRUY VẤN CHI TIẾT THEO THỜI GIAN:');
  lines.push('--------------------------------------------------------------------');
  lines.push(...logs);

  // Thêm \uFEFF (UTF-8 BOM) để mở bằng Notepad trên Windows không bị lỗi font tiếng Việt
  fs.writeFileSync(OUTPUT_FILE, '\uFEFF' + lines.join('\r\n'), 'utf8');
}

function getName(msg) {
  let i = 12, name = [];
  while (i < msg.length && msg[i] !== 0) {
    name.push(msg.toString('ascii', i + 1, i + 1 + msg[i]));
    i += msg[i] + 1;
  }
  return name.join('.');
}

server.on('message', (msg, rinfo) => {
  const name = getName(msg);
  const id = msg.readUInt16BE(0);
  if (name) {
    console.log(`[${getTimestamp()}] ${rinfo.address} -> ${name}`);
    trackDevice(rinfo.address, name);
  }
  pending.set(id, rinfo);
  upstreamSocket.send(msg, 53, UPSTREAM);
});

upstreamSocket.on('message', (msg) => {
  const id = msg.readUInt16BE(0);
  const rinfo = pending.get(id);
  if (rinfo) {
    server.send(msg, rinfo.port, rinfo.address);
    pending.delete(id);
  }
});

server.on('error', e => console.log('Lỗi:', e.message));

// Lưu dữ liệu lần cuối trước khi tắt bằng Ctrl + C
process.on('SIGINT', () => {
  writeReportFile();
  console.log('\nĐã lưu dữ liệu vào file:', OUTPUT_FILE);
  process.exit(0);
});

server.bind(53, '192.168.137.1', () => {
  console.log('DNS proxy đang chạy tại 192.168.137.1:53');
  console.log('Dữ liệu thiết bị sẽ tự động xuất ra file:', OUTPUT_FILE);
});
