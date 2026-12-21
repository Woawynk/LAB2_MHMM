# Lab 2 — Chia sẻ ghi chú bảo mật bằng C++

Nhóm: Huỳnh Thái Hoà (24127374), Nguyễn Hoài Đức (24127344).

## Kiến trúc

CLI là client: mã hóa tệp tại máy người gửi bằng AES-256-GCM, tạo khóa riêng cho từng tệp, sau đó chỉ gửi ciphertext lên server. Server dùng SQLite lưu tài khoản đã băm PBKDF2, ciphertext, JWT session và metadata link. Khi chia sẻ, client dùng ECDH P-256 + HKDF để tạo khóa phiên và bọc khóa AES của ghi chú; server giữ gói khóa đã bọc, không có khóa riêng để mở. Client người nhận giải mã ở máy mình.

Mặc định server chỉ bind `127.0.0.1`. Nếu dùng qua LAN, cần HTTPS với chứng thư được client tin cậy; không dùng HTTP thường để truyền mật khẩu/token qua mạng.

## Phụ thuộc

- C++20, CMake, MSVC (Windows)
- OpenSSL EVP: AES-256-GCM, PBKDF2-HMAC-SHA256, HMAC/JWT, ECDH P-256, HKDF
- cpp-httplib: HTTP/HTTPS client/server
- nlohmann/json: JSON
- SQLite: lưu dữ liệu bền vững

Các gói được khai báo trong `project_02_source/vcpkg.json`, dùng manifest mode để khôi phục dependency khi cấu hình CMake.

## Cài và build trên Windows

Cần Visual Studio Build Tools với workload “Desktop development with C++”, CMake và Git. Cài vcpkg, đặt biến môi trường `VCPKG_ROOT` trỏ đến thư mục vcpkg, mở PowerShell mới:

```powershell
cmake -S project_02_source -B project_02_source/build `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build project_02_source/build --config Release
```

Chương trình nằm tại `project_02_source/build/Release/lab2.exe`.

## Chạy thử trên cùng máy

```powershell
$bytes = New-Object byte[] 48
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$env:LAB2_JWT_SECRET = [Convert]::ToBase64String($bytes)

.\project_02_source\build\Release\lab2.exe server
```

Mở PowerShell thứ hai; mật khẩu nhập ẩn trong lúc chạy lệnh:

```powershell
$exe = '.\project_02_source\build\Release\lab2.exe'
& $exe register http://127.0.0.1:8080 <Ten dang nhap>
& $exe login http://127.0.0.1:8080 <Ten dang nhap>
```

Lệnh đăng nhập in JWT. Truyền JWT đó vào các lệnh yêu cầu token. Mỗi lần khởi động server cần đặt lại `LAB2_JWT_SECRET`; SQLite vẫn giữ user, note và share, nhưng token cũ không dùng được nếu secret đổi.

```powershell
$token = "Chuoi Token in ra terminal"
```

## Luồng sử dụng

Các lệnh bên dưới có hỗ trợ tham số mặc định, khi dùng tham số mặc định thì nhập "" thay cho tham số

- Token, url, file khóa có tham số mặc định
- Tham số mặc định của note_id chỉ sử dụng khi test chương trình (chỉ dùng 1 file note)
- username và share_id không hỗ trợ tham số mặc định

Người gửi (cli1) và người nhận (cli2) login và gán token riêng của 2 tài khoản

1. Người nhận tạo cặp khóa: `lab2 keygen private.pem public.der`. Private key được mã hóa bằng mật khẩu; gửi public key cho người chia sẻ qua một kênh khác (Zalo,...).

```powershell (cli2)
Set-Content -Path input.txt -Value "Day la noi dung ghi chu!" -> tạo ghi chú
& $exe keygen private.pem public.der -> nhập private_key và confirm
```

2. Người gửi tạo note: `lab2 upload <base-url> <token> <input-file> <note-key-file>`. Client lưu khóa note cục bộ và in ID.

```powershell (cli1)
& $exe upload http://127.0.0.1:8080 $token input.txt note.key
```

3. Chia sẻ: `lab2 share <base-url> <token> <note-id> <note-key-file> <public.der> <minutes>`. Server trả link `/api/share/<id>` có hạn. Xác minh fingerprint public key với người nhận qua kênh tin cậy trước khi dùng để giảm nguy cơ giả mạo khóa.

```powershell (cli1)
& $exe share http://127.0.0.1:8080 $token <Note-id tu buoc 2> note.key public.der 10
```

4. Người nhận chạy `lab2 open-share <base-url> <share-id> <private.pem> <output-file>`, nhập mật khẩu private key; client lấy ciphertext và giải mã cục bộ.

```powershell (cli2)
& $exe open-share http://127.0.0.1:8080 <share-id tu buoc 3> private.pem output.txt
Get-Content output.txt -> Doc noi dung
```

5. Chủ sở hữu có thể `list`, `download`, `revoke` hoặc `delete`.

Dùng `lab2` không kèm lệnh để xem cú pháp đầy đủ. Lệnh `server` nhận thêm bind, port, đường dẫn DB, và cặp `certificate.pem private-key.pem` để bật HTTPS.

## Giới hạn cần nêu trong báo cáo

- Public key người nhận cần xác thực fingerprint ngoài băng; ECDH đơn lẻ không chống giả mạo public key.
- Link share có thể bị thu hồi/hết hạn ở server; bản sao tệp/key đã tải trước đó không thể bị thu hồi.
- File key phía người gửi được lưu cục bộ dạng base64; cần giữ riêng và sao lưu an toàn.
- Mặc định chỉ chạy localhost. Muốn dùng LAN cần cấu hình TLS và kiểm tra chứng thư.
- Tải file hiện xử lý trong bộ nhớ, giới hạn HTTP body 64 MiB.

## Cấu trúc nộp

`project_02_source/` chứa `.cpp`, header, CMake và manifest; `project_02_test/` có checklist; `project_02_report/` có bản nháp PDF/Markdown. Hãy xác nhận thứ tự MSSV theo danh sách lớp trước khi chốt tên ZIP.
