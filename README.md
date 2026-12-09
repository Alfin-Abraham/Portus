# Portus | Secure LAN File Sharing

Portus is a self-hosted, local-network file sharing server built with **FastAPI** and **Uvicorn**. It runs directly from your machine and makes files instantly accessible to every device on your network — phones, tablets, laptops — through a clean browser UI, with no cloud services, no accounts, and no data leaving your LAN.

---

## Table of Contents

- [Features](#features)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Setup & Installation](#setup--installation)
  - [1. Clone the repository](#1-clone-the-repository)
  - [2. Create and activate a virtual environment](#2-create-and-activate-a-virtual-environment)
  - [3. Configure your PIN](#3-configure-your-pin)
  - [4. Generate SSL certificates (recommended)](#4-generate-ssl-certificates-recommended)
  - [5. Run the server](#5-run-the-server)
- [Accessing Portus](#accessing-portus)
- [iOS / iPadOS Setup](#ios--ipados-setup)
- [Supported File Types](#supported-file-types)
- [Security Overview](#security-overview)
- [Verifying Post-Quantum TLS](#verifying-post-quantum-tls)
- [Configuration Reference](#configuration-reference)
- [Platform Notes](#platform-notes)
- [License](#license)

---

## Features

- **Post-Quantum HTTPS out of the box** — Generates a private Root CA (restricted to `.local` domains via RFC 5280 `NameConstraints`) and a signed server certificate using Elliptic Curve Cryptography (ECDSA `SECP384R1`) via the `cryptography` library for universal browser and iOS trust compatibility, paired with hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`, with classical fallback) via OpenSSL 3.5+. No third-party CA required.
- **mDNS service discovery** — Registers itself on your LAN via Zeroconf so devices can reach it at `https://portus.local:6080` without configuring DNS.
- **PIN authentication** — Simple numeric PIN login loaded from a local `secrets.env` file, supporting `Enter`-key submission and screen reader announcements. Includes progressive IP-based brute-force lockouts with a live `MM:SS` countdown and automatic recovery, timing-attack mitigation, and inactivity-based session expiry with an advance warning prompt.
- **Resumable chunked uploads** — Large files are transferred in sequential 3 MB chunks with a server-side SHA-256 integrity check on every upload. No file size limit for uploads, protected by memory-safe stream consumption.
- **Multi-file uploads** — Upload multiple files in a single request, with up to 3 concurrent uploads enforced server-side.
- **HTTP range request streaming** — Downloads and inline media playback both support byte-range requests, enabling seek-ahead video/audio streaming in the browser.
- **Real-time UI updates & auto-reconnection** — Live file-list updates keep connected clients in sync without resetting idle session timers, while Server-Sent Events (SSE) and background health checks detect server shutdowns and automatically reconnect clients upon restart without requiring a manual refresh.
- **Upload cancellation** — In-progress uploads can be cancelled from the UI; partial files are cleaned up automatically.
- **Inline file viewer** — Images, videos, audio, PDFs, and text files open directly in the browser without downloading.
- **Dark / Light theme** — Persisted per-session; defaults to dark mode.
- **Automatic firewall management** — Opens and closes the required port on startup and shutdown for Windows (netsh) and Linux (UFW).
- **iOS `.mobileconfig` profile** — The SSL generator produces a ready-to-install Apple configuration profile that adds the Root CA to your device's trust store.
- **Cross-platform** — Runs on Windows, macOS, and Linux.

---

## Project Structure

```
Portus/
├── Portus.py               # FastAPI application & Uvicorn server entry point
├── Portus_SSL_genny.py     # SSL certificate & iOS mobileconfig generator
├── requirements.txt        # Python dependencies
├── secrets.env             # Your PIN (create this file — see Setup)
├── templates/
│   └── Portus.html         # Single-page browser UI (Tailwind CSS)
├── Portus_Dock/            # Auto-created — shared files are stored here
│   └── .uploads/           # Auto-created — temporary chunks during upload
└── Portus_Certificates/    # Auto-created by Portus_SSL_genny.py
    ├── root_key.pem        # Root CA private key  ⚠ move offline or delete after signing
    ├── root_cert.pem       # Root CA certificate (PEM)
    ├── root_cert.cer       # Root CA certificate (DER) — for manual installs
    ├── server_key.pem      # Server private key   ⚠ keep private
    ├── server_cert.pem     # Server certificate (PEM)
    └── root_ca.mobileconfig  # iOS/iPadOS trust profile
```

---

## Requirements

- Python 3.15.2 (with OpenSSL 3.5+ for hybrid post-quantum TLS 1.3)
- pip

Dependencies (installed via `requirements.txt`):

| Package | Version |
|---|---|
| fastapi | 0.129.0 |
| uvicorn | 0.41.0 |
| starlette | 0.52.1 |
| itsdangerous | 2.2.0 |
| cryptography | 51.0.1 |
| python-multipart | 0.0.22 |
| aiofiles | 25.1.0 |
| python-dotenv | 1.2.1 |
| pyOpenSSL | 26.5.1 |
| zeroconf | 0.148.0 |
| httpx | 0.29.0 |

---

## Setup & Installation

### 1. Clone the repository

```bash
git clone https://github.com/Alfin-Abraham/Portus.git
cd Portus
```

### 2. Create and activate a virtual environment

**Windows:**
```bash
python -m venv venv/ --prompt Portus
venv\Scripts\Activate.ps1
python.exe -m pip install --upgrade pip
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
python -m venv venv/ --prompt Portus
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Your terminal prompt will change to `(Portus)` confirming the environment is active.

### 3. Configure your PIN

Create a `secrets.env` file in the root `Portus/` directory:

```env
PIN=12345
```

Replace `12345` with any numeric PIN of your choice. This file is read at startup and is never transmitted.

### 4. Generate SSL certificates (recommended)

HTTPS is strongly recommended, especially for iOS devices which block non-HTTPS local servers by default.

```bash
python Portus_SSL_genny.py
```

This will generate all certificate files inside `Portus_Certificates/` and produce a `root_ca.mobileconfig` profile for iOS trust installation. Certificates are valid for **397 days** from the date of creation, and the Root CA embeds critical RFC 5280 `NameConstraints` restricting issuance strictly to `.local` DNS names (with all IPv4/IPv6 addresses excluded).

> **Hardening tip — move offline or delete `root_key.pem`:** `Portus.py` only needs `server_cert.pem` and `server_key.pem` at runtime, and new client devices only need the public `root_ca.mobileconfig` or `root_cert.cer`. Moving `Portus_Certificates/root_key.pem` to offline storage (or deleting it) after certificate generation eliminates the risk of anyone using your Root CA key to sign new certificates. Keep `server_key.pem` private and never share it.

### 5. Run the server

```bash
python Portus.py
```

If the SSL certificates are present, the server starts in HTTPS mode automatically. Otherwise it falls back to HTTP.

```
------------------------------------------------------------
Portus | Secure LAN File Sharing
------------------------------------------------------------

HTTPS mode enabled (SSL certificates found)

TO ACCESS FROM DEVICES ON YOUR NETWORK VISIT:
   https://portus.local:6080
```

Stop the server with `Ctrl + C`. The firewall rule and mDNS registration are cleaned up automatically on shutdown.

---

## Accessing Portus

Once the server is running, open a browser on any device connected to the same network and navigate to:

```
https://portus.local:6080
```

Enter your PIN to authenticate. Your session remains active for a **preset amount of time** of inactivity before requiring you to log in again.

> **Self-signed certificate warning:** Browsers will display a security warning on first visit. This is expected for self-signed certificates. You can dismiss it by clicking **"Show Details" → "Visit this website"** (Safari/iOS) or **"Advanced" → "Proceed"** (Chrome/Firefox). To eliminate the warning entirely on iOS, install the `.mobileconfig` profile (see below).

---

## iOS / iPadOS Setup

To trust the Portus Root CA on an iPhone or iPad and remove the certificate warning:

1. Copy `Portus_Certificates/root_ca.mobileconfig` to your device (via AirDrop, email, or by hosting it temporarily).
2. Open the file on your device and follow the prompts to **install the profile**.
3. Go to **Settings → General → About → Certificate Trust Settings**.
4. Enable **full trust** for the **Portus Root CA**.

> **About the iOS trust warning:** iOS always displays a generic warning when enabling full trust for any private Root CA. Because `Portus Root CA` is generated locally on your own machine, restricted to `.local` domains via RFC 5280 `NameConstraints`, and its private key (`root_key.pem`) can be moved offline or deleted immediately after signing, it cannot be used to intercept public internet traffic.

After completing these steps, Safari and other browsers will trust the Portus server certificate without warnings.

---

## Supported File Types

Portus accepts uploads for the following file categories:

| Category | Extensions & Filenames |
|---|---|
| Documents & Markup | `txt`, `rtf`, `srt`, `pdf`, `doc`, `docx`, `xls`, `xlsx`, `ppt`, `pptx`, `md`, `mdx`, `rst`, `adoc`, `org`, `tex`, `bib`, `man`, `csv`, `tsv`, `vcf` |
| Images, Fonts & 3D | `png`, `jpg`, `jpeg`, `gif`, `webp`, `svg`, `ico`, `bmp`, `tif`, `tiff`, `avif`, `heic`, `woff`, `woff2`, `ttf`, `otf`, `glb`, `gltf`, `stl`, `step`, `dxf`, `dwg` |
| Video | `mp4`, `avi`, `mkv`, `mov`, `webm` |
| Audio | `mp3`, `wav`, `flac`, `ogg`, `m4a`, `aac`, `opus` |
| Archives & Packages | `zip`, `rar`, `7z`, `tar`, `gz`, `tgz`, `xz`, `bz2`, `zst`, `deb`, `rpm`, `apk`, `ipa`, `dmg`, `pkg`, `msi`, `appimage`, `whl`, `vsix` |
| Code & Scripting | `py`, `ipynb`, `js`, `jsx`, `ts`, `tsx`, `html`, `css`, `scss`, `vue`, `svelte`, `c`, `h`, `cpp`, `hpp`, `cs`, `java`, `kt`, `go`, `rs`, `zig`, `swift`, `dart`, `php`, `rb`, `lua`, `r`, `jl`, `ex`, `hs`, `asm`, `sol`, `sh`, `bash`, `zsh`, `ps1`, `bat` |
| DevOps, Build & Config | `toml`, `ini`, `cfg`, `conf`, `env`, `plist`, `service`, `tf`, `tfvars`, `hcl`, `nix`, `cmake`, `ninja`, `bazel`, `sln`, `csproj`, `lock`, `sum`, `mod`, `diff`, `patch`, `log`, `pcap`, `pcapng` |
| Dotfiles & Extensionless | `.gitignore`, `.gitattributes`, `.dockerignore`, `.editorconfig`, `.env`, `.npmrc`, `.eslintrc`, `.prettierrc`, `.bashrc`, `.zshrc`, `Dockerfile`, `Makefile`, `Jenkinsfile`, `Vagrantfile`, `Procfile`, `Gemfile`, `LICENSE`, `README` |
| Data, APIs & ML | `db`, `sqlite`, `sqlite3`, `sql`, `json`, `jsonc`, `jsonl`, `bson`, `yml`, `yaml`, `xml`, `parquet`, `feather`, `arrow`, `avro`, `orc`, `proto`, `graphql`, `prisma`, `npy`, `npz`, `h5`, `pt`, `onnx`, `safetensors`, `gguf`, `pkl` |
| BI / Analytics | `pbix`, `pbit`, `pbip`, `twbx`, `twb`, `hyper`, `tds` |
| Binaries & Disk Images | `exe`, `bin`, `dll`, `so`, `dylib`, `o`, `obj`, `a`, `lib`, `sys`, `elf`, `ko`, `wasm`, `jar`, `pyc`, `iso`, `img`, `qcow2`, `vmdk`, `vhdx`, `hex`, `uf2`, `rom`, `pdb`, `dmp` |
| Certificates & Keys | `pem`, `crt`, `cer`, `der`, `key`, `pub`, `csr`, `p12`, `pfx`, `gpg`, `asc`, `sig`, `sha256`, `sha512`, `md5` |
| Apple | `mobileconfig` |

---

## Security Overview

| Mechanism | Detail |
|---|---|
| Transport security | TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`) and classical fallback (`X25519`, `secp256r1`, `secp384r1`), authenticated by a self-signed ECDSA (`SECP384R1`) certificate chain |
| Root CA scoping | Critical RFC 5280 `NameConstraints` restrict the Root CA strictly to `.local` DNS names and exclude all IPv4/IPv6 addresses; `root_key.pem` can be moved offline or deleted after signing |
| Authentication | Numeric PIN loaded from `secrets.env`, protected by constant-time comparison and progressive IP-based lockouts with live countdown recovery |
| Session management | Server-side sessions with a preset inactivity timeout limit; session secret regenerated on every restart |
| File path validation | Strict boundary enforcement via `os.path.commonpath` to prevent directory traversal |
| Filename sanitisation | Cross-platform sanitizer preserving original and Unicode filenames while blocking path traversal, control/header-injection characters, NTFS-invalid characters, and Windows reserved device names; paired with RFC 8187 UTF-8 `Content-Disposition` headers and HTML/attribute escaping in the UI |
| Upload integrity | Running SHA-256 hash computed during transfer; returned to client on completion |
| DoS Protection | Streaming chunk consumption with hard payload limits prevents memory exhaustion |
| Concurrent uploads | Capped at 3 simultaneous uploads via an asyncio semaphore |
| Max file size | Unlimited |
| Scope | LAN-only; no internet exposure by design |

> Portus is intended for trusted local networks. It is not hardened for exposure to the public internet.

---

## Verifying Post-Quantum TLS

With your virtual environment activated, you can verify that your Python/OpenSSL runtime supports `X25519MLKEM768` and that a live Portus server negotiates it over TLS 1.3.

### 1. Check runtime versions and ML-KEM availability (Windows / macOS / Linux)

```bash
python -c "import sys, ssl, cryptography, OpenSSL; print(sys.version); print(ssl.OPENSSL_VERSION); print('cryptography:', cryptography.__version__, 'pyOpenSSL:', OpenSSL.__version__)"
python -c "import ssl; ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); print([g for g in ctx.get_groups() if 'MLKEM' in g])"
```

Expected output includes `OpenSSL 3.5.x`, `cryptography: 51.0.1`, `pyOpenSSL: 26.5.1`, and `'X25519MLKEM768'` in the ML-KEM list.

### 2. Verify live TLS 1.3 hybrid key exchange and classical fallback

While `python Portus.py` is running in HTTPS mode, run these checks in a second terminal (with the virtual environment activated):

**Windows / macOS / Linux (Python):**
```bash
# Verify hybrid post-quantum negotiation (expected: TLSv1.3 X25519MLKEM768)
python -c "import ssl, socket; ctx = ssl._create_unverified_context(); ctx.set_groups('X25519MLKEM768:X25519:secp256r1:secp384r1'); s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 6080)), server_hostname='portus.local'); print(s.version(), s.group()); s.close()"

# Verify classical fallback for older LAN clients (expected: TLSv1.3 x25519)
python -c "import ssl, socket; ctx = ssl._create_unverified_context(); ctx.set_groups('X25519'); s = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 6080)), server_hostname='portus.local'); print(s.version(), s.group()); s.close()"
```

**Optional — OpenSSL 3.5+ CLI (if `openssl` is installed on your PATH):**

*macOS / Linux:*
```bash
openssl s_client -connect 127.0.0.1:6080 -groups X25519MLKEM768 -brief </dev/null
openssl s_client -connect 127.0.0.1:6080 -groups X25519 -brief </dev/null
```

*Windows (PowerShell):*
```powershell
"" | openssl s_client -connect 127.0.0.1:6080 -groups X25519MLKEM768 -brief
"" | openssl s_client -connect 127.0.0.1:6080 -groups X25519 -brief
```

---

## Configuration Reference

All constants are defined in the `Config` class in `Portus.py` and the `CertConfig` class in `Portus_SSL_genny.py`. Common values you may want to adjust:

| Setting | Default | Description |
|---|---|---|
| `Config.PORT` | `6080` | Port the server listens on |
| `Config.TLS_GROUPS` | `X25519MLKEM768:X25519:secp256r1:secp384r1` | Preferred TLS key-exchange groups (hybrid PQC first, with classical fallback) |
| `Config.SESSION_TIMEOUT_MINUTES` | `32` | Inactivity timeout before session expiry |
| `Config.MAX_CONCURRENT_UPLOADS` | `3` | Max simultaneous uploads |
| `Config.UPLOAD_CHUNK_SIZE` | `3 MB` | Chunk size for streaming uploads |
| `Config.DOWNLOAD_CHUNK_SIZE` | `3 MB` | Chunk size for streaming downloads |
| `Config.MDNS_DOMAIN` | `portus.local` | mDNS hostname advertised on the LAN (.local in hostname required) |
| `CertConfig.VALIDITY_DAYS` | `397` | Certificate validity period in days |

---

## Platform Notes

**Windows** — The server uses `WindowsSelectorEventLoopPolicy` for asyncio compatibility. Firewall rules are added and removed automatically via `netsh advfirewall`.

**Linux** — Firewall rules are managed via `sudo ufw`. You will be prompted for your sudo password if required.

**macOS** — Firewall rules are not managed automatically. If prompted, allow the connection via **Apple menu → System Settings → Network → Firewall**. Run `python Portus_SSL_genny.py` and install the `.mobileconfig` on any iOS devices to avoid certificate warnings in Safari.

---

## License

```
MIT License

Copyright (c) 2026 Alfin-Abraham

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```