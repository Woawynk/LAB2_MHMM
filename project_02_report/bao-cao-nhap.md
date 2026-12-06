# Báo cáo Lab 2 — Bản nháp C++

**Nhóm:** Huỳnh Thái Hoà (24127374), Nguyễn Hoài Đức (24127344)  
**Trạng thái:** Bản nháp để bổ sung kết quả kiểm thử thực tế trước khi nộp.

## 1. Tổng quan

Chương trình CLI/server chia sẻ tệp đã mã hóa. Client mã hóa tệp trước khi gửi; server quản lý tài khoản, token, ciphertext và link chia sẻ có thời hạn. Client người nhận dùng khóa riêng để giải mã ở máy của mình. Đề không bắt buộc giao diện đồ họa; tệp ghi chú có thể là tệp bất kỳ.

## 2. Thiết kế và kiến trúc

Client gửi mật khẩu để đăng nhập qua HTTP API, nhận JWT 12 giờ. Tệp được mã hóa cục bộ bằng AES-256-GCM với khóa ngẫu nhiên riêng cho từng tệp. Server giữ ciphertext, không nhận khóa ghi chú. Khi tạo link, client và người nhận dùng ECDH P-256 để tạo bí mật chung; HKDF-SHA256 dẫn xuất khóa phiên, rồi AES-256-GCM bọc khóa ghi chú. Server lưu ciphertext, ephemeral public key và khóa đã bọc. Người nhận mở khóa tệp tại client.

Public key phải được xác minh fingerprint qua kênh tin cậy riêng để giảm nguy cơ bị thay khóa. ECDH không tự xác thực danh tính.

Sơ đồ: Client gửi --(JWT + ciphertext)--> API/SQLite; Client nhận <--(link + ciphertext + wrapped key)--- API; Client nhận --(ECDH + AES-GCM)--> tệp rõ ở máy nhận.

## 3. Công cụ và thư viện

- C++20; Microsoft Visual Studio Build Tools 2022 (phiên bản cài đặt: 17.14.45); MSVC 14.44.35207.
- CMake và vcpkg manifest mode.
- OpenSSL 3.5.10: EVP AES-GCM, PBKDF2-HMAC-SHA256, HMAC, ECDH, HKDF và RNG.
- cpp-httplib 0.69.0: HTTP/HTTPS server/client.
- nlohmann/json 3.12.0: JSON.
- SQLite 3.54.1: dữ liệu bền vững.

Phiên bản đã được lấy từ gói vcpkg của bản dựng này; đối chiếu lại log CMake/vcpkg cuối cùng trước khi xuất PDF nộp.

## 4. Cài đặt và sử dụng

Điền lệnh build, cấu hình TLS nếu dùng LAN, các lệnh đăng ký/đăng nhập/upload/share/open-share, và cách chuẩn bị secret JWT dựa trên README.md. Ghi lại môi trường và lệnh thực tế đã dùng.

## 5. Chi tiết triển khai và giới hạn

Mật khẩu được băm PBKDF2-HMAC-SHA256 với salt 16 byte riêng và 600.000 vòng. JWT ký HMAC-SHA256, hết hạn sau 12 giờ. AES-GCM dùng nonce 12 byte và tag 16 byte. Khóa riêng ECDH lưu dạng PEM mã hóa bằng mật khẩu; bí mật ECDH và khóa HKDF được xóa khỏi buffer sau khi bọc/mở khóa phiên.

Server mặc định bind localhost. LAN cần HTTPS và chứng thư được client tin cậy. SQLite chỉ lưu ciphertext nhưng metadata và tài khoản vẫn là dữ liệu nhạy cảm. Bản hiện tại tải tệp vào bộ nhớ và giới hạn payload 64 MiB. Nếu người nhận đã tải tệp/khóa thì việc thu hồi link không xóa bản sao đó.

## 6. Thách thức và giải pháp

- Cần bảo đảm server không thấy khóa tệp: mã hóa tại client và chỉ gửi ciphertext.
- Cần chia sẻ khóa an toàn: dùng ECDH + HKDF để bọc khóa tệp; xác minh fingerprint public key ngoài băng.
- Cần giới hạn quyền truy cập: server kiểm tra thời hạn, xác thực chủ sở hữu, thu hồi link và xóa share khi xóa ghi chú.
- Ghi lại các lỗi triển khai thực tế và giải pháp sau khi nhóm hoàn tất chạy thử.

## 7. Kiểm thử

Chưa ghi kết quả cho đến khi chạy checklist trong `project_02_test/README.md`. Bổ sung bảng ca kiểm thử, kết quả đạt/không đạt, phiên bản phần mềm, ảnh terminal và lỗi đã sửa.

## 8. Cải tiến tương lai

Bổ sung client web giữ khóa trong URL fragment, kiểm soát số lượt mở, rate limit đăng nhập, dọn share hết hạn định kỳ, xử lý file streaming lớn, sao lưu an toàn, và xác thực danh tính khóa bằng chữ ký/chứng thư.
