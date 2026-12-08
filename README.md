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

Cần Visual Studio Build Tools với workload “Desktop development with C++”, CMake và Git. Ví dụ dưới đây dùng vcpkg ở `%LOCALAPPDATA%\dev\vcpkg`; nếu cài vcpkg nơi khác, đổi đường dẫn `$env:VCPKG_ROOT`. Chạy từ PowerShell tại thư mục gốc repository:

```powershell
$env:VCPKG_ROOT = Join-Path $env:LOCALAPPDATA 'dev\vcpkg'
$toolchain = Join-Path $env:VCPKG_ROOT 'scripts\buildsystems\vcpkg.cmake'
if (-not (Test-Path $toolchain)) { throw "Không tìm thấy vcpkg toolchain: $toolchain" }

cmake -S project_02_source -B project_02_source/build `
  "-DCMAKE_TOOLCHAIN_FILE=$toolchain" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build project_02_source/build --config Release --target lab2 http_client_test share_context_test
ctest --test-dir project_02_source/build -C Release --output-on-failure
```

Chương trình nằm tại `project_02_source/build/Release/lab2.exe`.

## Thử server và client trên Windows

Mở **PowerShell thứ nhất** từ thư mục gốc repository. Tạo secret JWT bằng API .NET tương thích cả Windows PowerShell 5.1 lẫn PowerShell 7, rồi giữ server chạy:
```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 48
$rng.GetBytes($bytes)
$rng.Dispose()
$env:LAB2_JWT_SECRET = [Convert]::ToBase64String($bytes)

.\project_02_source\build\Release\lab2.exe server 127.0.0.1 8080 .\lab2-demo.sqlite
```

Chờ dòng `Listening on http://127.0.0.1:8080`. Mở **PowerShell thứ hai**, cũng ở thư mục gốc. Dùng tên tài khoản thử nghiệm riêng để không đụng dữ liệu tài khoản khác:

```powershell
$exe = '.\project_02_source\build\Release\lab2.exe'
$base = 'http://127.0.0.1:8080'
& $exe register $base hoa_demo
```

Nhập mật khẩu dài ít nhất 10 ký tự và nhập lại giống hệt khi được hỏi. Trên Windows, ký tự không hiển thị khi nhập trong terminal tương tác. Sau khi đăng ký, đăng nhập:

```powershell
& $exe login $base hoa_demo
```

Lệnh đăng nhập in JWT. Sao chép token và gán vào `$token` (không đưa token vào README, Git hoặc ảnh chụp công khai):

```powershell
$token = 'DAN_JWT_VUA_NHAN_VAO_DAY'
& $exe upload $base $token .\project_02_source\test\fixture.txt .\demo-note.key
```

Ghi lại `Note ID` được in ra, rồi tải xuống và so sánh byte:

```powershell
$noteId = 'DAN_NOTE_ID_VUA_NHAN_VAO_DAY'
& $exe download $base $token $noteId .\demo-note.key .\downloaded-fixture.txt
Get-FileHash .\project_02_source\test\fixture.txt -Algorithm SHA256
Get-FileHash .\downloaded-fixture.txt -Algorithm SHA256
```

Hai giá trị SHA256 phải giống nhau. Để kiểm tra kết nối riêng, `curl.exe -i http://127.0.0.1:8080/api/notes` trả `401 Unauthorized` là bình thường vì yêu cầu chưa có Bearer token. Khi server khởi động lại, cần tạo lại `LAB2_JWT_SECRET`; SQLite vẫn giữ tài khoản và note nhưng token cũ sẽ không hợp lệ nếu secret thay đổi.

## Luồng sử dụng

1. Người nhận tạo cặp khóa: `lab2 keygen recipient-private.pem recipient-public.der`. Private key được mã hóa bằng mật khẩu; gửi public key cho người chia sẻ qua một kênh khác.
2. Người gửi tạo note: `lab2 upload <base-url> <token> <input-file> <note-key-file>`. Client lưu khóa note cục bộ và in ID.
3. Chia sẻ: `lab2 share <base-url> <token> <note-id> <note-key-file> <recipient-public.der> <minutes>`. Server trả link `/api/share/<id>` có hạn. Xác minh fingerprint public key với người nhận qua kênh tin cậy trước khi dùng để giảm nguy cơ giả mạo khóa.
4. Người nhận chạy `lab2 open-share <base-url> <share-id> <recipient-private.pem> <output-file>`, nhập mật khẩu private key; client lấy ciphertext và giải mã cục bộ.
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
