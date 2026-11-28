const dgram = require('dgram');
const UPSTREAM = '8.8.8.8'; // DNS thật dùng để chuyển tiếp

const server = dgram.createSocket('udp4');
const upstreamSocket = dgram.createSocket('udp4');

// map tạm để nối câu trả lời từ upstream về đúng client đã hỏi
const pending = new Map();

function getName(msg) {
  let i = 12, name = [];
  while (msg[i] !== 0) {
    name.push(msg.toString('ascii', i + 1, i + 1 + msg[i]));
    i += msg[i] + 1;
  }
  return name.join('.');
}

server.on('message', (msg, rinfo) => {
  const name = getName(msg);
  const id = msg.readUInt16BE(0);
  console.log('DNS query:', name, 'từ', rinfo.address);

  // lưu lại ai đã hỏi, để khi upstream trả lời thì gửi đúng người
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

server.bind(53, '192.168.137.1', () =>
  console.log('DNS proxy (log + chuyển tiếp) chạy tại 192.168.137.1:53')
);