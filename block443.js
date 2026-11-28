const net = require('net');
net.createServer(socket => {
  socket.on('error', () => {}); // bỏ qua lỗi reset, không để crash server
}).listen(443, '192.168.137.1',
  () => console.log('Đang giữ treo cổng 443 tại 192.168.137.1'));