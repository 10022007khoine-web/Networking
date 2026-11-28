# 🛡️ DNS Pro Monitor (DNS Firewall & Network Telemetry)

**DNS Pro Monitor** là một máy chủ DNS cục bộ kiêm tường lửa (DNS Sinkhole) và công cụ giám sát lưu lượng mạng theo thời gian thực được viết hoàn toàn bằng **Node.js thuần** (không cần cài đặt thư viện bên thứ ba).

Dự án giúp bạn chặn quảng cáo, theo dõi telemetry, nhận diện thiết bị kết nối vào mạng (như qua Wi-Fi Hotspot trên Windows), phân tích ứng dụng đang sử dụng và xuất báo cáo chi tiết.

---

## ✨ Tính năng nổi bật

* **🚫 DNS Sinkhole (Chặn quảng cáo & Tracking):** Tự động chặn các tên miền quảng cáo/thu thập dữ liệu (Google Ads, DoubleClick, TikTok Analytics, Firebase Logging, Zalo Log...) bằng cách trả về IP `0.0.0.0`.
* **🌐 Web Dashboard trực quan:** Giao diện quản lý chạy tại `http://localhost:8080`, tự động làm mới mỗi 4 giây, cho phép thêm/xóa tên miền chặn ngay trên trình duyệt.
* **📱 Nhận diện thiết bị thông minh:**
  * Tra cứu địa chỉ MAC qua bảng ARP và xác định hãng sản xuất thiết bị qua API (`macvendors.com`).
  * Nhận biết địa chỉ **MAC ngẫu nhiên (Randomized MAC)** và tự động suy đoán hãng/hệ điều hành (Apple/iOS, Samsung, Xiaomi, OPPO, Vivo...) dựa trên các tên miền đặc thù mà thiết bị truy vấn.
* **📊 Phân loại ứng dụng & Phát hiện bất thường:**
  * Tự động gắn nhãn ứng dụng (Zalo, Facebook/Meta, YouTube, TikTok, Google...).
  * Cảnh báo khi thiết bị có tần suất truy vấn bất thường (`> 25 yêu cầu / 10 giây`) hoặc hoạt động ngầm vào ban đêm (`0h - 5h`).
* **⚡ Bộ nhớ đệm (DNS Cache):** Lưu cache kết quả phân giải trong 60 giây giúp tăng tốc độ phản hồi và giảm tải cho DNS Upstream (`8.8.8.8`).
* **📁 Xuất báo cáo tự động:**
  * `du_lieu_dns.csv`: Ghi nối trực tiếp mọi truy vấn theo thời gian thực (hỗ trợ mở bằng Excel không lỗi font tiếng Việt).
  * `bao_cao_mang_pro.txt`: Báo cáo tổng hợp hồ sơ từng thiết bị và 100 truy vấn gần nhất.

---

## 📋 Yêu cầu hệ thống

* **Node.js** (khuyên dùng bản LTS v18 trở lên).
* **Quyền quản trị (Administrator / root):** Bắt buộc để mở cổng mạng mặc định của DNS (`Port 53`).
* **Cấu hình mạng:** Mặc định script lắng nghe tại IP `192.168.137.1` (dải IP mặc định của tính năng **Mobile Hotspot** trên Windows).

---

## 🚀 Hướng dẫn cài đặt và sử dụng

### Bước 1: Chuẩn bị môi trường mạng
Nếu bạn dùng tính năng **Mobile Hotspot** trên Windows để phát Wi-Fi cho điện thoại/thiết bị khác:
1. Bật **Mobile Hotspot** trên Windows (Card mạng ảo thường sẽ tự nhận IP `192.168.137.1`).
2. *(Tùy chọn)* Nếu bạn dùng dải IP mạng khác, hãy mở file `dns_pro.js` và sửa dòng:
   ```javascript
   const LISTEN_IP = '192.168.137.1'; // Đổi thành IP card mạng của bạn
   ```

### Bước 2: Khởi chạy máy chủ
Mở **Command Prompt (CMD)** hoặc **PowerShell** với quyền **Run as Administrator**, di chuyển đến thư mục chứa mã nguồn và chạy:

```bash
node dns_pro.js
```

Khi khởi động thành công, màn hình sẽ hiển thị:
```text
=========================================================
1. DNS Firewall đang chạy tại : 192.168.137.1:53
2. Mở trình duyệt xem trực tiếp: http://localhost:8080
3. Xuất báo cáo tự động ra   : bao_cao_mang_pro.txt & .csv
=========================================================
```

### Bước 3: Trỏ DNS trên thiết bị khách (Điện thoại / Máy tính)
Trên điện thoại kết nối vào Wi-Fi Hotspot, vào phần cài đặt Wi-Fi -> chuyển cấu hình **DNS** sang **Thủ công (Manual)** và nhập:
* **DNS Server:** `192.168.137.1` *(xóa các DNS phụ như 8.8.8.8 nếu có)*.

### Bước 4: Theo dõi trên Dashboard
Mở trình duyệt trên máy tính và truy cập:
👉 **[http://localhost:8080](http://localhost:8080)**

---

## 📂 Cấu trúc tệp tin

```text
├── dns_pro.js            # Mã nguồn chính của DNS Server & Web Dashboard
├── README.md             # Tài liệu hướng dẫn sử dụng
├── du_lieu_dns.csv       # File log chi tiết dạng bảng (tự động tạo khi chạy)
└── bao_cao_mang_pro.txt  # File báo cáo tổng hợp thiết bị (tự động tạo & cập nhật)
```

---

## ⚙️ Tùy chỉnh cấu hình

Bạn có thể chỉnh sửa các hằng số ở đầu tệp `dns_pro.js` để phù hợp với nhu cầu:

| Biến cấu hình | Giá trị mặc định | Mô tả |
| :--- | :--- | :--- |
| `LISTEN_IP` | `'192.168.137.1'` | Địa chỉ IP cục bộ mà DNS Server lắng nghe. |
| `DNS_PORT` | `53` | Cổng dịch vụ DNS tiêu chuẩn. |
| `WEB_PORT` | `8080` | Cổng truy cập giao diện Web Dashboard. |
| `UPSTREAM` | `'8.8.8.8'` | Máy chủ DNS chuyển tiếp (Google DNS hoặc `1.1.1.1`). |
| `blacklist` | `Set([...])` | Danh sách các tên miền bị chặn mặc định khi khởi động. |

---

## ⚠️ Lưu ý khi sử dụng
* Nhấn `Ctrl + C` trong cửa sổ Terminal để dừng chương trình an toàn; hệ thống sẽ tự động lưu bản cập nhật cuối cùng vào file `bao_cao_mang_pro.txt` trước khi thoát.
* Nếu gặp lỗi `EADDRINUSE` hoặc `EACCES` ở cổng `53`, hãy kiểm tra xem có dịch vụ DNS nào khác (như dịch vụ *Internet Connection Sharing* mặc định của Windows) đang chiếm cổng `53` hay không.
