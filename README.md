# Aloha Booster — stable per-app DNS diagnostic build

Đây là bản thiết kế lại từ v4, gồm toàn bộ source project, Gradle config và workflow build. Bản này sửa các lỗi runtime nền tảng: foreground VPN service/notification cho Android 15, notification icon thật, tự thêm Aloha vào allowlist, startForegroundService, kiểm tra trạng thái TUN, resolver cuối cùng và UDP checksum có pseudo-header IPv4 chuẩn.

## Giới hạn phải nói rõ

Bản này vẫn là **DNS-only per-app VPN** vì chưa có VPS/proxy/tunnel server. Nó không chuyển TCP 443, HTTP, QUIC, WebSocket hay video traffic của Aloha qua một đường hầm riêng. Vì vậy nó không thể đạt tác dụng như 1.1.1.1 trong các trường hợp nhà mạng chặn SNI/IP/HTTPS. Zalo, ngân hàng, game và app không chọn vẫn không nằm trong allowlist.

Muốn đạt hành vi như 1.1.1.1 nhưng chỉ cho Aloha, bước kế tiếp bắt buộc là thêm server/relay và TCP/UDP forwarding (tun2socks hoặc native user-space stack). Không nên phát hành bản này như VPN vượt chặn toàn diện.

## Build

Mở project trong Android Studio hoặc chạy GitHub Actions workflow `Build APK`. `compileSdk/targetSdk 35`, minSdk 26. APK release/debug được tạo từ source; ZIP phát hành nên giữ cả source project, không chỉ APK.

## Chẩn đoán trên app

Khi VPN chạy, màn hình hiển thị số packet vào TUN, số DNS thành công/lỗi và resolver cuối cùng. Nếu TUN tăng nhưng DNS lỗi, kiểm tra mạng/resolver. Nếu TUN không tăng, lỗi nằm ở route/allowlist/establish. HTTPS sau DNS vẫn là direct traffic theo giới hạn thiết kế.
