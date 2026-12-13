# Self-Hosted OpenWrt & Linux MCP Server (Go)

Server **Model Context Protocol (MCP)** ringan berbasis Go (*single static binary*, ~5 MB, **zero external dependencies**) untuk menghubungkan AI client (seperti **LobeChat**, **Gemini CLI**, **Claude Code**, atau **Cursor**) secara aman ke router OpenWrt (ARM64/ARMv7/MIPS) maupun server Linux.

Dilengkapi dengan **Human-in-the-Loop Approval via Telegram** sehingga AI bebas membaca, mencari kode, melakukan *patch*, dan menjalankan pengujian otomatis, namun tetap **terkunci** dan wajib meminta persetujuan tombol fisik di Telegram sebelum menjalankan `git commit`, `git push`, restart container Docker, atau perubahan konfigurasi sistem.

---

## Fitur Utama

- **MCP Streamable HTTP (`2025-03-26`):** Mendukung endpoint standar `POST /mcp` (JSON-RPC 2.0) dan `GET /health` dengan autentikasi `Authorization: Bearer <MCP_API_KEY>` (*constant-time comparison*).
- **Zero External Go Dependencies:** Dikompilasi murni menggunakan *standard library* Go (`CGO_ENABLED=0`) sehingga berjalan ringan di perangkat dengan RAM terbatas (seperti STB OpenWrt 1–2 GB RAM).
- **Telegram Inline-Button Approval:** Perintah sensitif otomatis ditahan hingga pemilik sah (`TELEGRAM_CHAT_ID`) menekan **`✅ Izinkan Sekali`** atau **`❌ Tolak`** di bot Telegram.
- **Native Fast Search & Token Guard:** Pencarian kode langsung di Go (`search_project`) tanpa *spawn* proses shell berulang, pembacaan file per rentang baris (`start_line`–`end_line`), serta pemotongan output otomatis (`MAX_OUTPUT_CHARS`) agar konteks LLM tetap cepat dan hemat token.
- **Defense-in-Depth Security:**
  - Validasi *path* ketat dengan resolusi *symlink* (`filepath.EvalSymlinks`) agar AI tidak bisa keluar dari `ALLOWED_DIRS`.
  - Pembersihan variabel rahasia (`MCP_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) dari environment *child process*.
  - Pemblokiran operator *shell chaining* (`;`, `&&`, `||`, `` ` ``, `$(`, `>`, `<`) pada `run_safe_command`.
- **100% Configurable (Tanpa Hardcode):** Seluruh nama server, direktori kerja, whitelist perintah/skrip tambahan, dan skrip pengujian diatur lewat `/etc/mcp-server.env`.

---

## Arsitektur Alur Kerja

```text
[AI Client: LobeChat / Gemini CLI / Cursor]
       │  HTTPS POST /mcp (JSON-RPC + Bearer Token)
       ▼
[Cloudflare Tunnel (cloudflared)]  ──► Tanpa perlu port forwarding router
       │  Forward lokal ke 127.0.0.1:8787
       ▼
[mcp-server (Single Binary Go)]
       ├──► Zona Aman (Auto-Allowed):
       │      read_project_file, search_project, write_or_patch_file,
       │      run_project_check, git status/diff/log/add, docker ps/logs
       │
       └──► Zona Privileged (Human-in-the-Loop):
              git commit/push, docker compose, restart service, dll.
              ──► Kirim pesan ke Bot Telegram ──► Tunggu ketukan tombol pemilik
```

---

## Instalasi Cepat (Satu Baris)

Skrip `install.sh` ditulis dalam POSIX `/bin/sh` murni sehingga kompatibel dengan **BusyBox `ash` (OpenWrt `procd`)** maupun **Debian/Ubuntu/Armbian (`systemd`)**.

### 1. Instalasi Baru (Interaktif)
Jalankan sebagai `root` di OpenWrt atau Linux:

```sh
curl -fsSL [https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh](https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh) | sh
```

*(Jika Anda menggunakan fork repositori sendiri, cukup tambahkan variabel `GITHUB_REPO`:)*
```sh
curl -fsSL [https://raw.githubusercontent.com/USERNAME/REPO/main/install.sh](https://raw.githubusercontent.com/USERNAME/REPO/main/install.sh) | GITHUB_REPO=USERNAME/REPO sh
```

Installer akan otomatis:
1. Mendeteksi arsitektur CPU (`linux-arm64`, `linux-amd64`, `linux-armv7`, `linux-mipsle`, atau `linux-mips`).
2. Mengunduh binary statis terbaru ke `/root/bin/mcp-server` (OpenWrt) atau `/usr/local/bin/mcp-server` (Linux).
3. Memandu pengisian `/etc/mcp-server.env` (`chmod 600`) dan membuat *API Key* acak secara otomatis.
4. Mendaftarkan dan menyalakan service daemon (`procd` di OpenWrt atau `systemd` di Linux).

### 2. Update Binary Tanpa Mengubah Konfigurasi
```sh
curl -fsSL [https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh](https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh) | sh -s -- --update
```

### 3. Uninstall Service & Binary
```sh
curl -fsSL [https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh](https://raw.githubusercontent.com/ajisetiawan716/mrasxnet-mcp/main/install.sh) | sh -s -- --uninstall
```

---

## Konfigurasi (`/etc/mcp-server.env`)

Salin dari `.env.example` atau ubah langsung `/etc/mcp-server.env`, lalu restart service agar perubahan berlaku.

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `MCP_SERVER_NAME` | `openwrt-mcp-server` | Nama identitas server MCP yang tampil di client & notifikasi Telegram. |
| `MCP_LISTEN_ADDR` | `127.0.0.1:8787` | Alamat & port lokal. Gunakan `127.0.0.1:8787` jika diakses via Cloudflare Tunnel. |
| `MCP_API_KEY` | *(wajib)* | Token rahasia untuk header `Authorization: Bearer <MCP_API_KEY>`. |
| `ALLOWED_DIRS` | `/opt/workspace` | Daftar path absolut workspace yang boleh diakses AI (pisahkan dengan koma). |
| `DEFAULT_WORKDIR` | *(item pertama `ALLOWED_DIRS`)* | Direktori kerja bawaan jika parameter `workdir` tidak diisi oleh AI. |
| `TELEGRAM_BOT_TOKEN` | `""` | Token bot dari `@BotFather`. Jika dikosongkan, server berjalan dalam mode *read-only* (`run_privileged_command` nonaktif). |
| `TELEGRAM_CHAT_ID` | `0` | ID numerik Telegram milik Anda (cek via `@userinfobot`). Hanya ID ini yang bisa menyetujui perintah. |
| `EXTRA_SAFE_BINS` | `""` | Tambahan nama binary CLI yang diizinkan di `run_safe_command` (misal: `uci,ubus`). |
| `EXTRA_SAFE_SCRIPTS` | `""` | Tambahan path absolut skrip yang boleh dijalankan tanpa approval Telegram (misal: `/root/bin/handoff.py`). |
| `SMOKE_TEST_CMD` | `""` | Perintah kustom untuk `run_project_check` saat `check_type="smoke"`. Jika kosong, otomatis mencari `./test_smoke.sh` atau `./smoke_test.sh`. |
| `APPROVAL_TIMEOUT_SEC` | `60` | Batas waktu tunggu ketukan tombol approval di Telegram (detik). |
| `COMMAND_TIMEOUT_SEC` | `45` | Batas waktu eksekusi perintah shell sebelum dihentikan otomatis (detik). |
| `MAX_OUTPUT_CHARS` | `7500` | Batas maksimal karakter output per tool agar konteks AI tetap cepat dan hemat token. |

---

## Daftar Tool MCP yang Tersedia

| Nama Tool | Izin | Fungsi & Kegunaan |
| :--- | :--- | :--- |
| `read_project_file` | Otomatis | Membaca file di dalam `ALLOWED_DIRS` dengan dukungan `start_line` dan `end_line`. |
| `search_project` | Otomatis | Mencari fungsi, variabel, atau pola regex di seluruh file proyek secara native (mengabaikan `.git`, `node_modules`, `__pycache__`). |
| `write_or_patch_file` | Otomatis | Mengedit bagian kode spesifik (`mode="patch"`) atau menulis file baru (`mode="overwrite"`) di dalam `ALLOWED_DIRS`. |
| `run_project_check` | Otomatis | Pengujian kode otomatis tanpa approval Telegram: `syntax` (`py_compile`, `go vet`, `node --check`, `sh -n`), `smoke` (`test_smoke.sh`), dan `unit` (`unittest`/`pytest`/`go test`/`npm test`). |
| `run_safe_command` | Otomatis | Menjalankan perintah baca/dev tunggal: `ls`, `cat`, `grep`, `find`, `ps`, `free`, `df`, `git status/diff/log/add`, `docker ps/logs/stats/inspect`, serta whitelist tambahan. |
| `run_privileged_command` | **Approval Telegram** | Menjalankan perintah sistem, `git commit`, `git push`, `docker compose`, restart service, atau skrip di luar whitelist setelah disetujui pemilik via Telegram. |

---

## Menghubungkan ke AI Client

### 1. LobeChat (WebUI / Self-Hosted)
1. Buka **Settings → MCP Servers → Add Custom MCP**.
2. Isi konfigurasi berikut:
   - **Name:** `my-mcp` (atau sesuai `MCP_SERVER_NAME`)
   - **Type:** `Streamable HTTP`
   - **URL:** `https://mcp.domain-anda.com/mcp` *(atau `http://192.168.1.1:8787/mcp` jika LobeChat berjalan di jaringan lokal yang sama)*
   - **Headers:** `Authorization: Bearer <MCP_API_KEY>`
3. Klik **Save** lalu tekan **Sync / Refresh Tools** hingga 6 tool muncul.

### 2. Gemini CLI (`~/.gemini/settings.json`)
```json
{
  "mcpServers": {
    "openwrt-mcp": {
      "httpUrl": "[https://mcp.domain-anda.com/mcp](https://mcp.domain-anda.com/mcp)",
      "headers": {
        "Authorization": "Bearer GANTI_DENGAN_MCP_API_KEY"
      }
    }
  }
}
```

### 3. Ekspos Aman via Cloudflare Tunnel (`cloudflared`)
Jangan pernah membuka port `8787` langsung ke WAN publik. Gunakan ingress Cloudflare Tunnel:

```yaml
ingress:
  - hostname: mcp.domain-anda.com
    service: [http://127.0.0.1:8787](http://127.0.0.1:8787)
  - service: http_status:404
```

---

## Manajemen Service & Troubleshooting

### OpenWrt (`procd`)
```sh
/etc/init.d/mcp-server start
/etc/init.d/mcp-server stop
/etc/init.d/mcp-server restart
logread -e mcp-server | tail -n 30
```

### Debian / Ubuntu / Armbian (`systemd`)
```sh
systemctl status mcp-server
systemctl restart mcp-server
journalctl -u mcp-server -n 30 --no-pager
```

### Cek Kesehatan Endpoint
```sh
curl -i [http://127.0.0.1:8787/health](http://127.0.0.1:8787/health)
```
Output `HTTP/1.1 200 OK` dengan body `OK` menandakan server aktif.

---

## Build Manual (Cross-Compile)

Jika ingin mengompilasi binary sendiri dari kode sumber tanpa GitHub Actions:

```sh
# OpenWrt ARM64 (Amlogic S905X, Raspberry Pi 4, Rockchip, dll.)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o mcp-server-linux-arm64 .

# Linux x86_64 (VPS / PC)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o mcp-server-linux-amd64 .

# OpenWrt ARMv7 (32-bit)
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="-s -w" -o mcp-server-linux-armv7 .

# OpenWrt MIPS Little-Endian (MediaTek MT7621 / Ramips)
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -ldflags="-s -w" -o mcp-server-linux-mipsle .
```
