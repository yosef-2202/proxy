# ws_proxy — Proxy WebSocket-to-TCP (SOCKS5 + HTTP/HTTPS)

Dự án Python gọn nhẹ (chỉ dùng `aiohttp`) giúp tạo một **WebSocket-to-TCP proxy có xác thực token**.
- **Server (`server.py`)**: nhận kết nối WebSocket tại `/ws`, kiểm tra `Authorization: Bearer <PROXY_TOKEN>`, chặn các dải IP nội bộ/loopback mặc định để tránh SSRF, và chuyển tiếp TCP hai chiều (hỗ trợ half-close `{"eof": true}`).
- **Client (`client.py`)**: mở cổng nội bộ `127.0.0.1:1080`, tự động nhận diện cả **SOCKS5** lẫn **HTTP/HTTPS Proxy (`CONNECT`)** trên cùng một cổng, đã đặt `trust_env=False` để không bị lặp vòng khi bật System Proxy của Windows.

## Cấu trúc thư mục

- `server.py` — Proxy server (`/`, `/ws`)
- `client.py` — Proxy client cục bộ (SOCKS5 + HTTP/HTTPS)
- `requirements.txt` — Thư viện cần cài (`aiohttp`)
- `Dockerfile` — Build & chạy `server.py` bằng Docker
- `.env.example` — Mẫu biến môi trường
- `test_proxy.py` — Bộ kiểm thử tự động

## 1. Cài đặt

```powershell
cd ws_proxy
pip install -r requirements.txt
```

Tạo một token ngẫu nhiên mạnh:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## 2. Chạy Server

### Chạy thử tại máy (local)

```powershell
$env:PROXY_TOKEN = "your-long-random-token"
$env:PORT = "8080"
python server.py
```

Mặc định server chặn kết nối tới IP nội bộ (`127.0.0.1`, `10.x.x.x`, `192.168.x.x`, ...). Chỉ đặt `ALLOW_PRIVATE_TARGETS=1` khi kiểm thử cục bộ.

### Triển khai lên host Python / Docker / VPS

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `python server.py`
- **Biến môi trường bắt buộc:** `PROXY_TOKEN` (server sẽ từ chối khởi động nếu thiếu)
- **Biến tùy chọn:** `HOST` (mặc định `0.0.0.0`), `PORT` (mặc định `8080`), `ALLOW_PRIVATE_TARGETS` (mặc định `0`)

Hoặc dùng Docker:

```bash
docker build -t ws-proxy .
docker run -d -p 8080:8080 -e PROXY_TOKEN="your-long-random-token" ws-proxy
```

> **Lưu ý về Render gói Free:**
> - Service tự ngủ đông sau **15 phút** không có HTTP request (kết nối lại phải chờ 30–60 giây).
> - Cấu hình yếu (`0.1 CPU`, `512 MB RAM`) và có giới hạn băng thông (100 GB/tháng), kết nối WebSocket kéo dài có thể bị ngắt giữa chừng.
> - Chạy proxy/tunnel trên gói miễn phí có thể vi phạm *Acceptable Use Policy* của Render và dẫn tới khóa tài khoản. Nên cân nhắc chạy trên VPS riêng nếu cần dùng ổn định lâu dài.

## 3. Chạy Client trên Windows

```powershell
python client.py --server wss://your-app.example.com/ws --token "your-long-random-token" --port 1080
```

Bạn cũng có thể truyền `https://...` (client tự chuyển sang `wss://` và thêm `/ws` nếu thiếu), hoặc đặt qua biến môi trường:

```powershell
$env:PROXY_SERVER = "wss://your-app.example.com/ws"
$env:PROXY_TOKEN = "your-long-random-token"
python client.py
```

## 4. Cách sử dụng proxy cục bộ (`127.0.0.1:1080`)

### Kiểm tra nhanh bằng `curl`

```powershell
# HTTP/HTTPS proxy
curl.exe -x http://127.0.0.1:1080 https://ifconfig.me

# SOCKS5 proxy (socks5h để resolve DNS qua server)
curl.exe -x socks5h://127.0.0.1:1080 https://ifconfig.me
```

### Cấu hình Windows Proxy

1. Mở **Settings → Network & internet → Proxy**.
2. Ở mục **Manual proxy setup**, bật **Use a proxy server**.
3. Nhập Address: `127.0.0.1`, Port: `1080` → nhấn **Save**.
4. Khi không dùng nữa, nhớ tắt đi để máy vào mạng trực tiếp.

*(Với trình duyệt dùng SOCKS5 như Firefox, chọn Manual proxy configuration → SOCKS Host `127.0.0.1`, Port `1080`, chọn SOCKS v5 và tick "Proxy DNS when using SOCKS v5".)*

## 5. Chạy kiểm thử

```powershell
python -m py_compile server.py client.py test_proxy.py
python test_proxy.py
```
