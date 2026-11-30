# Aloha Booster

## Bản v2: Booster kiểu Samsung + VPN theo ứng dụng

Đây là app trung tâm đơn giản: mở Aloha, xin quyền VPN một lần, rồi chỉ định tuyến DNS của các app được chọn qua VPN riêng. Các app không được chọn như Zalo, ngân hàng và game không nằm trong VPN. App không phải máy ảo, không chỉnh Hz, không ép hiệu năng hệ thống.

### Giới hạn quan trọng

VPN Android per-app hiện tại chỉ có route tới DNS giả `10.111.222.1/32`. Bản này xử lý DNS bằng DNS-over-TLS có SNI đúng (`cloudflare-dns.com`, `dns.google`) và socket đều được `protect()` để tránh vòng lặp VPN. Dữ liệu TCP/HTTPS sau khi phân giải tên miền vẫn đi trực tiếp. Vì vậy nó giúp các trường hợp nhà mạng chặn bằng DNS, nhưng không đảm bảo vượt chặn SNI/IP/HTTP của mọi website. Muốn chuyển toàn bộ HTTPS của Aloha qua đường hầm riêng cần một proxy/tunnel hợp pháp bên ngoài hoặc máy chủ VPN; không thể đạt bằng DNS-only VPN.

### Cài và build

Giải nén, upload toàn bộ nội dung bên trong thư mục `AlohaBooster` vào root repository GitHub. GitHub Actions đã có sẵn Gradle và Android SDK; workflow không dùng `gradle-wrapper.jar`.

File ẩn cần giữ hoặc tạo trực tiếp trên GitHub:

`\.github/workflows/build.yml` — nội dung nằm trong ZIP, dùng `gradle/actions/setup-gradle@v4` để cài Gradle 8.9 và `gradle assembleDebug`.

`\.gitignore` — giữ ở root để không upload thư mục build/local.

Trong GitHub: **Actions → Build APK → Run workflow**. Tải artifact `AlohaBooster-APK`. Cài `app-debug.apk`.

### Tự bật/tắt

Nút **MỞ ALOHA + KẾT NỐI** sẽ xin quyền VPN nếu cần, bật tunnel và mở Aloha. Khi quay lại Booster, tùy chọn **Tự ngắt khi quay lại Booster** sẽ dừng tunnel. Android không cho app biết tuyệt đối người dùng đã “đóng” ứng dụng đích nếu không dùng quyền đặc biệt; quay lại Booster là tín hiệu an toàn để dừng.

### Android 15 / Galaxy S25 Ultra

Cấu hình `compileSdk/targetSdk 35`, minSdk 26. Không cần root, không cần môi trường ảo. Khi Android hiển thị hộp thoại VPN, hãy chấp nhận. Nếu Aloha dùng DoH riêng hoặc hard-coded IP, DNS VPN không thể điều khiển kết nối đó.


### v4 tối ưu tốc độ

DNS trong VPN ưu tiên UDP qua socket đã protect (độ trễ thấp), cache phản hồi 60 giây theo truy vấn, chỉ dùng DNS-over-TLS khi UDP thất bại. DoT có timeout ngắn hơn để không làm mỗi trang chờ hàng giây.
