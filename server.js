const express = require('express');
const path = require('path');
const dns = require('dns');
const net = require('net');
const dns2 = require('dns2');
const { Packet } = dns2;

// ====== CẤU HÌNH ======
const SERVER_IP = '192.168.10.2';
const HTTP_PORT = 80;
const DNS_PORT = 53;
const UPSTREAM_DNS = ['8.8.8.8', '1.1.1.1'];
// ======================

const upstreamResolver = new dns.Resolver();
upstreamResolver.setServers(UPSTREAM_DNS);

const allowedClients = new Set();

// 1) DNS SERVER (UDP:53)
const dnsServer = dns2.createServer({
  udp: true,
  handle: (request, send, rinfo) => {
    const response = Packet.createResponseFromRequest(request);
    const question = request.questions[0];
    if (!question) return;

    const { name } = question;
    const clientIp = rinfo.address;

    if (allowedClients.has(clientIp)) {
      upstreamResolver.resolve4(name, (err, addresses) => {
        if (!err && addresses && addresses.length > 0) {
          addresses.forEach((address) => {
            response.answers.push({
              name,
              type: Packet.TYPE.A,
              class: Packet.CLASS.IN,
              ttl: 60,
              address,
            });
          });
          console.log(`[DNS] (đã login) ${clientIp} hỏi "${name}" -> ${addresses.join(', ')}`);
        }
        send(response);
      });
      return;
    }

    // Chưa login -> Trả về IP laptop với TTL cực ngắn (5 giây) để tránh lưu cache lâu
    response.answers.push({
      name,
      type: Packet.TYPE.A,
      class: Packet.CLASS.IN,
      ttl: 5,
      address: SERVER_IP,
    });

    console.log(`[DNS] (chưa login) ${clientIp} hỏi "${name}" -> trả về ${SERVER_IP}`);
    send(response);
  },
});

dnsServer.listen({ udp: DNS_PORT })
  .then(() => console.log(`[DNS] Đang lắng nghe UDP:${DNS_PORT}`))
  .catch((err) => console.error('[DNS] Lỗi:', err.message));

// 2) HTTP SERVER (TCP:80)
const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use((req, res, next) => {
  console.log(`[HTTP] ${req.method} ${req.url} (từ ${req.ip})`);
  next();
});

// Ép phản hồi chuyển hướng chuẩn cho Samsung / Android / iOS / Windows
const captiveEndpoints = [
  '/generate_204',
  '/gen_204',
  '/mobile/status.php',
  '/hotspot-detect.html',
  '/library/test/success.html',
  '/connecttest.txt',
  '/ncsi.txt',
  '/success.txt',
  '/canonical.html'
];

app.get(captiveEndpoints, (req, res) => {
  res.status(302)
     .set('Cache-Control', 'no-store, no-cache, must-revalidate')
     .set('Location', `http://${SERVER_IP}/`)
     .send(`<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;url=http://${SERVER_IP}/"></head><body>Đăng nhập Wi-Fi...</body></html>`);
});

app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.post('/connect', (req, res) => {
  const clientIp = req.ip.replace(/^::ffff:/, '');
  allowedClients.add(clientIp);
  console.log(`[CONNECT] ${clientIp} đã bấm đăng nhập. Danh sách hiện tại:`, [...allowedClients]);
  res.json({ ok: true, message: 'Đã kết nối Internet thành công!' });
});

// Bắt mọi đường dẫn HTTP lạ khác lúc chưa login -> đẩy về trang chủ
app.use((req, res) => {
  res.redirect(302, `http://${SERVER_IP}/`);
});

app.listen(HTTP_PORT, () => {
  console.log(`[HTTP] Đang lắng nghe port ${HTTP_PORT}`);
});

// 3) Đóng kết nối HTTPS (TCP:443) ngay lập tức để ép điện thoại dùng HTTP:80
const httpsRejectServer = net.createServer((socket) => {
  socket.destroy();
});
httpsRejectServer.listen(443, () => {
  console.log('[HTTPS-Probe] Đã chặn port 443 để ép hiện popup');
});