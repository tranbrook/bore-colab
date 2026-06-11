# Bore SSH Tunnel — Hướng dẫn cài đặt trên Google Colab

> Phiên bản: bore-cli 0.7.0-colab (fork tối ưu cho Colab)
> Binary: `~/boressh/target/release/bore` (2.9MB, x86_64 Linux)
> Nguồn: fork từ [ekzhang/bore](https://github.com/ekzhang/bore)

---

## Tổng quan

Bore là công cụ tạo TCP tunnel cho phép SSH vào Google Colab từ máy local. Fork này bổ sung:

| Tính năng | Mô tả |
|-----------|--------|
| 🔄 **Auto-reconnect** | Tự động kết nối lại khi mất kết nối (exponential backoff + jitter) |
| 💾 **Port persistence** | Giữ nguyên port qua các lần reconnect (lưu `/tmp/bore_port`) |
| 🆔 **Client ID** | UUID cho mỗi session để server nhận diện client |
| 🔌 **`bore colab`** | Lệnh 1-click: cài SSH → tạo password → kết nối tunnel |
| 🔗 **`bore ssh`** | Quick SSH connect wrapper |
| 🛡️ **Extended handshake** | HelloExt message hỗ trợ backward-compatible |
| 📡 **Health monitoring** | Heartbeat từ server, pong từ client |

---

## Cài đặt nhanh (3 cách)

### Cách 1: Upload binary (nhanh nhất)

```python
# Cell 1 — Colab
from google.colab import files
uploaded = files.upload()  # Chọn file bore (binary)
!chmod +x bore && mv bore /usr/local/bin/
!bore version
```

### Cách 2: Build từ source trên Colab

```python
# Cell 1 — Colab
%%bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
git clone https://github.com/YOUR_USER/boressh.git /tmp/boressh 2>/dev/null
cd /tmp/boressh && cargo build --release 2>&1 | tail -3
cp target/release/bore /usr/local/bin/
bore version
```

### Cách 3: Download từ URL

```python
# Cell 1 — Colab
!wget -q BINARY_URL -O bore && chmod +x bore && mv bore /usr/local/bin/
!bore version
```

---

## Sử dụng

### 1. Tạo SSH tunnel trên Colab

```python
# Cell 2 — Colab
import random, string

# Sinh password ngẫu nhiên
password = ''.join(random.choices(string.ascii_letters + string.digits, k=12))
print(f"🔑 Password: {password}")

# Chạy tunnel (thay bore.pub bằng server của bạn)
!bore colab --to bore.pub --password {password}
```

Output sẽ hiển thị:
```
╔════════════════════════════════════════════════════╗
║        🎉 COLAB SSH TUNNEL READY!                 ║
╠════════════════════════════════════════════════════╣
║  Server:   bore.pub:XXXXX                         ║
║  User:     root                                   ║
║  Password: xxxxxxxxxxxx                           ║
║  ClientID: abc12345...                            ║
╠════════════════════════════════════════════════════╣
║  ⚡ Auto-reconnect enabled                        ║
║  🔒 Port persistence: port XXXXX reserved 5 min  ║
╚════════════════════════════════════════════════════╝
```

### 2. Kết nối từ máy local

```bash
# Cách 1: bore ssh wrapper
./bore ssh root@bore.pub:PORT

# Cách 2: ssh trực tiếp
ssh root@bore.pub -p PORT -o StrictHostKeyChecking=no

# Với identity file
./bore ssh root@bore.pub:PORT -i ~/.ssh/id_rsa
```

### 3. Với secret (bảo vệ tunnel)

```bash
# Trên Colab
bore colab --to bore.pub --secret my_secret_key

# Trên máy local (nếu chạy bore server riêng)
bore server --secret my_secret_key
```

---

## Chạy bore server riêng (VPS)

```bash
# Trên VPS/server của bạn
./bore server --port 5000 --secret my_secret

# Trên Colab — kết nối đến VPS
bore colab --to YOUR_VPS_IP:5000 --secret my_secret
```

---

## CLI Reference

| Lệnh | Mô tả |
|------|--------|
| `bore colab --to HOST` | Tạo SSH tunnel đến bore server |
| `bore colab --to HOST --secret KEY` | Có xác thực |
| `bore colab --to HOST --port 2222` | Chỉ định port cố định |
| `bore colab --to HOST --password abc` | Đặt password SSH |
| `bore colab --to HOST --ssh-port 2222` | Forward port SSH khác |
| `bore ssh user@host:port` | Quick SSH connect |
| `bore local --to HOST --port PORT` | Forward port local (gốc) |
| `bore server` | Chạy bore server |
| `bore server --secret KEY` | Server có xác thực |
| `bore version` | Xem phiên bản |

---

## Architecture

### Auto-reconnect flow

```
Client connects → Hello(client_id, preferred_port)
        ↓
Server responds → HelloExt(port, port_persistent)
        ↓
Listening loop (heartbeat, proxy connections)
        ↓
Connection lost → Wait (exponential backoff + jitter)
        ↓
Reconnect → Hello(same client_id, same port)
        ↓
Server reassigns port → Continue listening
```

### Port persistence

- Client ID là UUID duy nhất cho mỗi session
- Port được lưu vào `/tmp/bore_port` trên Colab
- Khi reconnect, client gửi preferred_port → server cố tình cấp cùng port
- Thời gian giữ port: 5 phút (configurable trên server)

### Source code structure

```
~/boressh/
├── src/
│   ├── main.rs       # CLI entry + Colab setup logic
│   ├── client.rs     # Client với auto-reconnect
│   ├── server.rs     # Server với port reservation
│   ├── shared.rs     # Protocol messages (HelloExt, ClientId, etc.)
│   ├── auth.rs       # HMAC-SHA256 authentication
│   └── lib.rs        # Re-exports
├── Cargo.toml        # bore-cli v0.7.0-colab
└── target/release/bore  # 2.9MB binary
```

---

## Troubleshooting

| Vấn đề | Giải pháp |
|---------|-----------|
| `could not connect to bore.pub` | Kiểm tra internet, thử `ping bore.pub` |
| `server requires authentication` | Thêm `--secret` khớp với server |
| SSH connection refused | Kiểm tra SSH đã chạy: `pgrep sshd` |
| Port thay đổi khi reconnect | Server không hỗ trợ port persistence (cần server mới) |
| Binary không chạy | Kiểm tra architecture: `file bore` → phải là x86_64 |

---

## Build local

```bash
cd ~/boressh
cargo build --release
# Output: target/release/bore (2.9MB)
```

## Key dependencies

- `tokio` — async runtime
- `tokio-util` — Delimited codec (length-delimited frames)
- `clap` — CLI argument parsing
- `serde` + `serde_json` — serialization
- `hmac` + `sha2` — authentication
- `uuid` — client ID generation
- `fastrand` — jitter for reconnect backoff
- `anyhow` — error handling
- `tracing` — structured logging
