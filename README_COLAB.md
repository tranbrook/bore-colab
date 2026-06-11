# bore-colab — Colab-optimized fork of bore

A modern, simple TCP tunnel in Rust optimized for **Google Colab SSH access**.

## Features over upstream bore

- 🔄 **Auto-reconnect** with exponential backoff (survives Colab proxy drops)
- 🔒 **Port persistence** across reconnections (SSH config stays valid)
- 💓 **Health monitoring** with 10s heartbeats (detects dead connections fast)
- 🚀 **One-command Colab setup** — `bore colab` does everything
- 🔑 **One-command SSH** — `bore ssh` connects automatically
- 🛡️ **TLS support** for tunnel encryption
- 📦 **Embedded Colab installer** as Python one-liner

## Quick Start

### On Colab (paste in a cell):
```python
!wget -q https://github.com/YOU/bore-colab/releases/latest/download/bore-colab-x86_64 -O bore && chmod +x bore
!./bore colab --server bore.pub --secret mysecret
```

### On your machine:
```bash
bore ssh bore.pub:PORT --user root
```

## Building
```bash
cargo build --release
```
