# Khai báo sử dụng công cụ AI (AI Usage Declaration)

Tài liệu này minh bạch việc sử dụng các công cụ trí tuệ nhân tạo (AI) trong quá trình thiết kế, lập trình, kiểm thử và biên soạn tài liệu cho đồ án **KidGate**, kèm theo quy trình kiểm chứng thực tế do nhóm thực hiện.

---

## 1. Danh sách công cụ AI đã sử dụng

| Công cụ AI | Mục đích sử dụng chính | Phạm vi áp dụng |
| :--- | :--- | :--- |
| **Antigravity / Gemini Coding Assistant** | Hỗ trợ sinh khung mã nguồn, gợi ý cấu trúc module FastAPI/SQLAlchemy/Windows Agent, viết unit test, gỡ lỗi (debugging), và rà soát lỗ hổng bảo mật. | `/server`, `/agent`, `/dashboard`, `/tests`, `/docs` |
| **Google Stitch** | Hỗ trợ phác thảo ý tưởng bố cục giao diện UI/UX (Tailwind CSS) cho trang Web Dashboard. | `/dashboard/templates` |

---

## 2. Chi tiết các phần có sử dụng AI & Cách nhóm đã kiểm chứng

| Hạng mục | Nội dung AI hỗ trợ | Cách nhóm tự kiểm chứng & xác nhận |
| :--- | :--- | :--- |
| **Backend API & Bảo mật (`/server`)** | Gợi ý cấu trúc FastAPI, mô hình SQLAlchemy WAL, băm mật khẩu Argon2id, mã hóa AES-256-GCM, ký chính sách HMAC-SHA256, TOTP 2FA và kiểm tra quyền sở hữu Anti-IDOR. | - Chạy bộ kiểm thử tự động `pytest` (`test_security_and_crypto.py`, `test_api_and_workflows.py`).<br>- Kiểm tra thủ công các trường hợp đăng nhập sai 5 lần (khóa 15 phút), gọi API không có CSRF token (bị từ chối), và thử truy cập chéo `child_id` giữa 2 tài khoản phụ huynh khác nhau. |
| **Windows Agent & Lọc mạng (`/agent`)** | Hỗ trợ viết `ScreenTimeEngine` (`time.monotonic()`, `GetLastInputInfo`), `AppController` (SHA-256), `LocalDNSProxyServer` (`127.0.0.1:53`, SafeSearch CNAME, chặn DoH) và `OGKTrayApp` (`pystray` + `tkinter`). | - Chạy `pytest tests/unit/test_agent_engines.py`.<br>- Thực nghiệm trực tiếp trên Windows 10/11: đổi tên `notepad.exe` để kiểm tra nhận diện SHA-256; lùi đồng hồ Windows 3 giờ; dùng `nslookup` và Wireshark kiểm tra truy vấn DNS `127.0.0.1:53` & SafeSearch; kiểm tra chế độ `uninstall_agent.ps1` yêu cầu mật khẩu phụ huynh. |
| **Giao diện Web (`/dashboard`)** | Hỗ trợ ghép template Jinja2 + HTMX + TailwindCSS, biểu đồ Chart.js, song ngữ Việt/Anh (`vi.json`/`en.json`), bong bóng chat và xem ảnh chụp màn hình minh bạch. | - Kiểm tra thực tế trên trình duyệt máy tính và điện thoại (qua LAN & Cloudflare Tunnel).<br>- Kiểm tra luồng giao tiếp WebSocket giữa Dashboard và Tray UI (khóa máy, cộng giờ, chat 2 chiều, snapshot minh bạch). |
| **Kịch bản tự động & Tài liệu (`/tests`, `/docs`)** | Hỗ trợ viết script chạy nhanh (`start_kidgate.bat`), khung báo cáo kỹ thuật và kiểm tra chính tả/nhất quán tài liệu. | - Tự chạy `start_kidgate.bat` ở cả chế độ All-in-One (`[1]`/`[2]`), Server (`[3]`) và Máy Trẻ em (`[5]`).<br>- Rà soát toàn bộ số liệu đo đạc, ảnh chụp Wireshark và nội dung báo cáo so với kết quả chạy thực tế. |

---

## 3. Cam kết của nhóm
- Nhóm hiểu rõ kiến trúc, giao thức mạng, cơ chế bảo mật và từng dòng mã nguồn được sử dụng trong đồ án.
- Mọi đoạn mã do AI gợi ý đều đã được nhóm đọc lại, chỉnh sửa cho phù hợp với bài toán thực tế, kiểm thử tự động và thực nghiệm trực tiếp trên Windows 10/11 trước khi nộp.
