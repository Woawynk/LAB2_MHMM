# Hướng dẫn ôn vấn đáp — Secure Note Share

Tài liệu này tóm tắt cách ứng dụng hoạt động, cách build/chạy, phần đã kiểm thử và các câu hỏi có thể gặp khi bảo vệ bài. Đây là tài liệu ôn tập, không thay thế báo cáo PDF hoặc kết quả chạy thủ công của nhóm.

## 1. Tóm tắt trong 30 giây

Đây là ứng dụng C++20 dạng CLI và HTTP server để chia sẻ tệp an toàn. Client tạo khóa AES-256 riêng cho mỗi tệp, mã hóa tệp bằng AES-256-GCM trước khi tải lên; server chỉ lưu ciphertext và metadata. Khi chia sẻ, client dùng ECDH P-256 với public key của người nhận, HKDF-SHA256 để dẫn xuất khóa bọc, rồi mã hóa khóa tệp. Người nhận lấy ciphertext và gói khóa qua link, dùng private key của mình mở khóa tệp ở máy cục bộ.

## 2. Kiến trúc và luồng dữ liệu

```mermaid
flowchart LR
    O["Client chủ sở hữu"] -->|"HTTPS/HTTP API: JWT + ciphertext"| S["C++ HTTP server"]
    S <--> D["SQLite: tài khoản, ciphertext, share metadata"]
    O -->|"public key người nhận + khóa tệp đã bọc"| S
    R["Client người nhận"] -->|"share ID"| S
    S -->|"ciphertext + wrapped key + note_id"| R
    R -->|"private key + ECDH/HKDF + AES-GCM"| F["Tệp rõ trên máy nhận"]
```

Server chịu trách nhiệm xác thực tài khoản, phân quyền chủ sở hữu, lưu ciphertext, tạo/kiểm tra thời hạn và thu hồi link. Mã hóa nội dung, giải mã nội dung và mở khóa tệp chia sẻ diễn ra ở client.

### Một lần tải lên và chia sẻ

1. Người dùng đăng ký; server tạo salt ngẫu nhiên và lưu salt cùng password hash, không lưu mật khẩu thô.
2. Khi đăng nhập đúng, server cấp JWT HS256 có hạn 12 giờ. Các thao tác yêu cầu tài khoản gửi token dưới dạng Bearer token.
3. Client tạo khóa AES ngẫu nhiên 32 byte và nonce ngẫu nhiên 12 byte, mã hóa byte của tệp bằng AES-256-GCM. Client gửi nonce, ciphertext và tag đã mã hóa Base64; khóa AES được giữ ở client.
4. Người nhận tạo cặp khóa ECDH P-256. Private key được lưu dạng PEM có bảo vệ bằng mật khẩu; public key DER và fingerprint được đưa cho người gửi qua kênh riêng.
5. Người gửi tạo khóa ECDH tạm thời cho lần chia sẻ, tính shared secret với public key người nhận, rồi dùng HKDF-SHA256 dẫn xuất khóa bọc. Khóa AES của tệp được bọc bằng AES-256-GCM.
6. Server lưu gói khóa đã bọc, ciphertext và thời hạn share. Gói khóa được dẫn xuất với `note_id` làm salt của HKDF.
7. Người nhận dùng link để lấy share. Phản hồi có `note_id`; client dùng đúng giá trị đó để tính lại khóa HKDF, mở khóa AES của tệp, rồi giải mã ciphertext.

## 3. Thành phần chính trong mã nguồn

| Tệp | Trách nhiệm |
|---|---|
| [`src/main.cpp`](../project_02_source/src/main.cpp) | Đọc tham số dòng lệnh, khởi chạy server hoặc CLI. |
| [`src/app.cpp`](../project_02_source/src/app.cpp) | HTTP endpoints, xác thực Bearer token, lệnh CLI và thao tác đọc/ghi tệp. |
| [`src/crypto.cpp`](../project_02_source/src/crypto.cpp) | AES-GCM, PBKDF2, JWT/HMAC, ECDH, HKDF, fingerprint và Base64. |
| [`src/store.cpp`](../project_02_source/src/store.cpp) | Schema SQLite và các thao tác tài khoản, note, share, thời hạn/thu hồi. |
| [`include/`](../project_02_source/include) | Khai báo các giao diện crypto, store và ứng dụng. |
| [`test/share_context_test.cpp`](../project_02_source/test/share_context_test.cpp) | Kiểm thử ECDH + SQLite cho luồng share và giải mã tệp. |
| [`CMakeLists.txt`](../project_02_source/CMakeLists.txt) | Cấu hình build C++20 và CTest. |
| [`vcpkg.json`](../project_02_source/vcpkg.json) | Khai báo dependency để vcpkg cài đúng thư viện. |

## 4. Dữ liệu và API

SQLite có ba bảng chính:

- `users`: username, salt và password hash.
- `notes`: ID, chủ sở hữu, ciphertext và thời điểm tạo.
- `shares`: share ID, note ID, wrapped key và thời điểm hết hạn.

Các endpoint chính:

| Endpoint | Mục đích |
|---|---|
| `POST /api/register`, `POST /api/login` | Đăng ký và lấy JWT. |
| `POST /api/notes`, `GET /api/notes`, `GET/DELETE /api/notes/{id}` | Tạo, liệt kê, tải hoặc xóa note của chủ sở hữu. |
| `POST /api/notes/{id}/share` | Tạo share có thời hạn, từ 1 đến 10.080 phút. |
| `GET/DELETE /api/share/{id}` | Lấy share hoặc thu hồi share; đọc share không cần tài khoản, thu hồi cần token chủ sở hữu. |

ID note và share được tạo từ 24 byte ngẫu nhiên, mã hóa theo Base64 URL-safe. Xóa note làm các share liên quan bị xóa theo khóa ngoại. Share hết hạn trả HTTP 410; share không tồn tại hoặc đã bị thu hồi trả HTTP 404.

## 5. Lựa chọn bảo mật cần giải thích

- **AES-256-GCM:** vừa mã hóa vừa xác thực toàn vẹn. Nếu sai khóa hoặc ciphertext/tag bị sửa, giải mã thất bại. Mỗi lần upload tạo khóa và nonce mới.
- **PBKDF2-HMAC-SHA256:** password hash 32 byte, salt riêng 16 byte, 600.000 vòng. Salt khác nhau giúp cùng mật khẩu không tạo cùng hash.
- **JWT HS256:** chữ ký HMAC-SHA256 với secret cấu hình ngoài chương trình; token hết hạn sau 12 giờ. Server yêu cầu `LAB2_JWT_SECRET` dài tối thiểu 32 byte.
- **ECDH P-256 + HKDF-SHA256:** hai phía tự tính cùng shared secret mà không gửi shared secret qua server. HKDF biến shared secret thành khóa bọc 32 byte với `note_id` làm salt và chuỗi context cố định làm info.
- **Fingerprint public key:** ECDH tự nó không xác minh danh tính. Người gửi cần xác minh fingerprint với người nhận qua kênh tin cậy để giảm nguy cơ bị thay public key.
- **TLS:** mặc định server bind `127.0.0.1`. Khi dùng trên mạng, phải bật HTTPS và bảo đảm client tin cậy chứng thư; HTTP thường không bảo vệ password/token trên đường truyền.

## 6. Build và chạy trên Windows

### Điều kiện

- Visual Studio Build Tools 2022 với workload C++ và Windows SDK.
- CMake, Git và vcpkg; đặt `VCPKG_ROOT` trỏ đến thư mục vcpkg.
- Các dependency được khai báo trong `project_02_source/vcpkg.json`: OpenSSL, cpp-httplib, nlohmann-json và SQLite.

### Cấu hình và build

Chạy trong PowerShell từ thư mục gốc dự án:

```powershell
cmake -S project_02_source -B project_02_source/build `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build project_02_source/build --config Debug --target lab2 share_context_test
ctest --test-dir project_02_source/build -C Debug --output-on-failure
```

Nếu `cmake` chưa có trong `PATH`, mở Developer PowerShell của Visual Studio hoặc gọi `cmake.exe` nằm trong thư mục CMake của Visual Studio. Bản đã build trong môi trường phát triển hiện tại là `project_02_source/build/Debug/lab2.exe`.

### Chạy một phiên thử

PowerShell thứ nhất — tạo secret ngẫu nhiên rồi khởi động server:

```powershell
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 48
$rng.GetBytes($bytes)
$env:LAB2_JWT_SECRET = [Convert]::ToBase64String($bytes)
$rng.Dispose()
.\project_02_source\build\Debug\lab2.exe server
```

PowerShell thứ hai — đăng ký/đăng nhập; chương trình yêu cầu nhập password:

```powershell
$exe = '.\project_02_source\build\Debug\lab2.exe'
& $exe register http://127.0.0.1:8080 hoa
& $exe login http://127.0.0.1:8080 hoa
```

Sao chép JWT được lệnh `login` in ra và dùng cho các lệnh cần xác thực:

```powershell
$token = '<JWT vừa nhận>'
& $exe keygen .\recipient-private.pem .\recipient-public.der
& $exe upload http://127.0.0.1:8080 $token .\sample.pdf .\sample.key
& $exe list http://127.0.0.1:8080 $token
```

Lệnh `upload` in note ID. Xác minh fingerprint public key với người nhận qua kênh riêng, sau đó chia sẻ:

```powershell
& $exe share http://127.0.0.1:8080 $token 'NOTE_ID' .\sample.key .\recipient-public.der 60
```

Lệnh in URL share. Người nhận chạy `open-share` với share ID trong URL và private key tương ứng; chương trình hỏi mật khẩu private key và ghi tệp đã giải mã ra đường dẫn được chỉ định. Chủ sở hữu có thể dùng `revoke` để thu hồi link hoặc `delete` để xóa note. Chạy executable không có lệnh để xem cú pháp đầy đủ.

## 7. Kiểm thử và kết quả đã xác minh

Đã build thành công hai target `lab2` và `share_context_test` bằng Visual Studio 2022 Build Tools. CTest chạy **1/1 test đạt**.

Kiểm thử tự động `share_context_test` tạo tài khoản, note ciphertext, cặp khóa người nhận và share trong SQLite; xác nhận phản hồi có đúng `note_id`, người nhận khôi phục đúng khóa và nội dung tệp, đồng thời dùng nhầm `share_id` làm context HKDF bị từ chối.

Đây chưa phải bằng chứng rằng toàn bộ checklist thủ công đã chạy. Trước khi nộp, nhóm cần tự thực hiện và ghi kết quả cho đăng ký trùng, password sai, token không hợp lệ/hết hạn, sửa ciphertext, hết hạn/thu hồi share, quyền sở hữu và public/private key không khớp. Không ghi các ca này là “đạt” nếu chưa chạy.

### Phiên bản trong build hiện tại

- C++20, MSVC 19.44.35230.0 (toolset 14.44.35207).
- Visual Studio Build Tools 2022 / MSBuild 17.14.60.
- CMake 3.31.6.
- OpenSSL 3.5.10; cpp-httplib 0.69.0; nlohmann-json 3.12.0; SQLite 3.54.1.

Phiên bản lấy từ CMake, MSBuild và manifest trạng thái vcpkg của build hiện tại; nếu cấu hình lại trên máy khác, hãy ghi phiên bản thực tế của máy đó.

## 8. Giới hạn và hướng phát triển

- Khóa note được lưu phía người gửi thành chuỗi Base64 trong file riêng, không được mã hóa bởi ứng dụng; phải bảo vệ file này. Mất khóa thì không thể giải mã note.
- Người nhận cần private key và mật khẩu private key; chỉ có share URL không đủ để giải mã.
- Thu hồi hoặc hết hạn ngăn truy cập link mới, nhưng không xóa được plaintext/key mà người nhận đã tải trước đó.
- ECDH chưa có xác thực danh tính public key tích hợp; fingerprint cần xác minh ngoài băng.
- Tệp được đọc toàn bộ vào bộ nhớ. Server giới hạn HTTP body 64 MiB; do Base64/JSON có overhead, kích thước tệp thực tế tối đa thấp hơn giới hạn body.
- Chưa có rate limit đăng nhập, refresh token, quản lý thiết bị/session, streaming file lớn hoặc giao diện đồ họa.
- Hướng phát triển: bảo vệ note key bằng kho khóa hệ điều hành, streaming, rate limit, dọn share hết hạn định kỳ, xác thực public key bằng chữ ký/chứng thư và bổ sung kiểm thử tích hợp HTTP.

## 9. Câu hỏi vấn đáp thường gặp

### Vì sao server không giải mã được tệp?

Client tạo khóa AES ngẫu nhiên và chỉ gửi nonce, ciphertext, tag. Khóa không nằm trong payload note; khóa lưu cục bộ ở người gửi. Với share, server chỉ lưu khóa AES đã được bọc bằng khóa dẫn xuất từ ECDH.

### Vì sao dùng AES-GCM thay vì chỉ AES-CBC?

GCM cung cấp cả confidentiality và kiểm tra toàn vẹn/xác thực. Nếu dữ liệu bị sửa, xác minh tag thất bại thay vì trả về plaintext không đáng tin cậy.

### ECDH có gửi khóa riêng qua mạng không?

Không. Mỗi phía giữ private key tại máy mình; chỉ public key được trao đổi. Hai phía tính ra shared secret độc lập. Sau đó HKDF dẫn xuất khóa bọc; shared secret và khóa dẫn xuất được xóa khỏi buffer sau khi dùng trong các luồng bọc/mở.

### Vì sao vẫn cần kiểm tra fingerprint public key?

ECDH chỉ thiết lập bí mật chung với public key nhận được, không chứng minh public key thuộc đúng người nhận. Kẻ trung gian có thể thay public key nếu danh tính key không được xác minh. So sánh fingerprint qua kênh khác giúp phát hiện việc thay key.

### `note_id` dùng làm gì khi mở khóa share?

`note_id` là salt đầu vào HKDF ở cả phía bọc và phía mở. `share_id` chỉ định danh link ở server, không phải context dùng để dẫn xuất khóa. Test hồi quy bảo đảm dùng `share_id` nhầm sẽ không mở được khóa.

### Link hết hạn có xóa bản tệp đã tải không?

Không. Server có thể từ chối link sau khi hết hạn hoặc thu hồi, nhưng không thể thu hồi plaintext hay khóa mà người nhận đã lưu trước đó.

### Vì sao mật khẩu vẫn gửi lên server lúc đăng nhập?

Server phải nhận password để xác thực, nhưng database chỉ giữ salt và password hash PBKDF2. Trong môi trường ngoài máy cục bộ, request đăng nhập phải đi qua HTTPS để bảo vệ password và JWT trên đường truyền.

### Giới hạn quan trọng nhất của bản hiện tại là gì?

Khóa note cục bộ chưa được bảo vệ bởi ứng dụng ngoài việc lưu thành Base64; HTTPS phải được cấu hình khi chạy qua mạng; xác thực public key cần làm ngoài băng; tệp lớn chưa được stream; và chỉ một test ECDH/SQLite tự động đang được chạy trong CTest.
