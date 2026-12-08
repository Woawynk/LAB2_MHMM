# Checklist kiểm thử Lab 2

Ghi kết quả, lệnh, phiên bản compiler/thư viện, thời điểm và ảnh chụp terminal vào báo cáo sau khi chạy thật. Các bước dưới đây là kế hoạch, chưa đánh dấu đạt trước khi thực hiện.

## Automated tests
- Build `lab2`, `http_client_test` and `share_context_test`, then run `ctest --test-dir project_02_source/build -C Release --output-on-failure`.
- `http_client_test` starts a local HTTP server on an ephemeral port and verifies that registration requests omit an empty Authorization header while authenticated requests send the Bearer token.
- `share_context_test` covers ECDH key wrapping/unwrapping and SQLite share context.

## Authentication
- Đăng ký thành công, đăng ký trùng trả lỗi; username/password ngắn bị từ chối.
- Đăng nhập đúng nhận JWT; mật khẩu sai trả 401.
- Thiếu token, token bị sửa, token hết hạn đều không truy cập được `/api/notes`.
- Khởi động lại server: SQLite vẫn còn dữ liệu; token còn phụ thuộc `LAB2_JWT_SECRET`.

## Encryption
- Tải một tệp text và một tệp binary; server chỉ nhận JSON chứa nonce/ciphertext/tag.
- Tải xuống bằng key đúng khôi phục đúng byte; key sai và ciphertext bị chỉnh sửa đều bị AES-GCM từ chối.
- Mỗi lần upload sinh key và nonce mới; key không có trong payload gửi server.

## Expiry and revocation
- Tạo share thời hạn ngắn, người nhận đọc được trước hạn.
- Sau khi hết hạn, GET share trả 410; share ID không tồn tại trả 404.
- Thu hồi share khi chưa hết hạn làm link trả 404; xóa note làm các share liên quan mất hiệu lực.
- User khác không thể liệt kê/xóa note hoặc thu hồi share của chủ sở hữu.

## E2E key exchange
- Tạo cặp khóa recipient; người gửi share với đúng public key; private key tương ứng mở được file.
- Public key/private key không khớp, mật khẩu private sai, wrapped key bị sửa đều thất bại.
- Kiểm tra server chỉ thấy ephemeral public key và khóa note đã bọc, không có note key rõ.
- Đổi public key đầu vào rồi xác nhận fingerprint ngoài băng; ghi rõ giới hạn xác thực danh tính.
- Chạy kiểm thử tự động ECDH + SQLite bằng `ctest --test-dir project_02_source/build -C Debug --output-on-failure`; test xác nhận client nhận đúng `note_id` của share để giải bọc khóa, đồng thời từ chối dùng `share_id` làm ngữ cảnh HKDF.
