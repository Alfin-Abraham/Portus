# Standard library imports
import asyncio
import hashlib
import logging
import mimetypes
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import AsyncGenerator, List, Optional
from urllib.parse import quote

# Third-party imports
import aiofiles
import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.middleware.sessions import SessionMiddleware
from zeroconf import ServiceInfo, Zeroconf


if platform.system() == 'Windows':
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


class _SuppressConnNoise(logging.Filter):
    _NOISE = (
        'WinError 10054',
        'ConnectionResetError',
        'SSL connection is closed',
        'SSL handshake failed',
        'Too little data for declared Content-Length',
    )
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not any(phrase in msg for phrase in self._NOISE)


_conn_noise_filter = _SuppressConnNoise()
for _logger_name in ('uvicorn.error', 'uvicorn.access', 'asyncio',
                      'uvicorn.protocols.http.h11_impl',
                      'uvicorn.protocols.http.httptools_impl',
                      'uvicorn.protocols.https'):
    logging.getLogger(_logger_name).addFilter(_conn_noise_filter)


def _custom_asyncio_exception_handler(loop, context):
    """Suppresses non-critical errors"""
    exc = context.get('exception')
    msg = context.get('message', '')

    if isinstance(exc, AssertionError) and 'Data should not be empty' in str(exc):
        return
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return
    if 'SSL connection is closed' in msg or 'WinError 10054' in msg:
        return
    if isinstance(exc, asyncio.CancelledError) and _server_shutting_down:
        return
    if 'Too little data for declared Content-Length' in str(exc):
        return

    loop.default_exception_handler(context)


# ------------------------------
# CONFIGURATION
# ------------------------------

class Config:
    """Application configuration constants."""
    PORT = 6080
    HOST = '0.0.0.0'
    DEBUG = False

    SHARED_FILES_FOLDER = 'Portus_Dock'
    TEMP_UPLOADS_FOLDER = os.path.join(SHARED_FILES_FOLDER, '.uploads')
    CERT_DIR = 'Portus_Certificates'
    CERT_FILE = os.path.join(CERT_DIR, 'server_cert.pem')
    KEY_FILE = os.path.join(CERT_DIR, 'server_key.pem')
    TLS_GROUPS = 'X25519MLKEM768:X25519:secp256r1:secp384r1'

    SESSION_TIMEOUT_MINUTES = 32
    PERMANENT_SESSION_LIFETIME = timedelta(hours=10)

    UPLOAD_CHUNK_SIZE = 3 * 1024 * 1024
    DOWNLOAD_CHUNK_SIZE = 3 * 1024 * 1024
    MAX_CONCURRENT_UPLOADS = 3
    
    ALLOWED_EXTENSIONS = {
        # Documents & markup
        'txt', 'rtf', 'pdf', 'srt', 'md', 'mdx', 'rst', 'adoc', 'org', 'tex', 'bib', 'man', 'vcf',
        'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
        # Images & vector/font/3D assets
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'icns', 'bmp', 'tif', 'tiff', 'avif', 'heic', 'heif',
        'woff', 'woff2', 'ttf', 'otf', 'eot',
        'glb', 'gltf', 'stl', 'fbx', 'dae', 'ply', '3mf', 'step', 'stp', 'iges', 'igs', 'dxf', 'dwg',
        # Audio & video
        'mp3', 'wav', 'flac', 'ogg', 'm4a', 'aac', 'opus',
        'mp4', 'avi', 'mkv', 'mov', 'webm',
        # Archives & packages
        'zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'xz', 'bz2', 'lz4', 'zst', 'zstd', 'br', 'lzma', 'cpio', 'ar',
        'cab', 'deb', 'rpm', 'apk', 'ipa', 'dmg', 'pkg', 'msi', 'appimage', 'whl', 'egg', 'nupkg', 'vsix', 'crx', 'xpi',
        # Binaries, libraries, bytecode, firmware & disk images
        'exe', 'bin', 'dll', 'so', 'dylib', 'o', 'obj', 'a', 'lib', 'sys', 'drv', 'elf', 'ko',
        'wasm', 'wat', 'class', 'jar', 'war', 'ear', 'pyc', 'pyo', 'pyd',
        'iso', 'img', 'qcow2', 'vmdk', 'vdi', 'vhd', 'vhdx',
        'hex', 's19', 'srec', 'uf2', 'rom', 'fw', 'pdb', 'map', 'dmp', 'core',
        # Source code & scripting
        'py', 'pyi', 'ipynb', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx',
        'html', 'htm', 'css', 'scss', 'sass', 'less', 'styl', 'vue', 'svelte', 'astro', 'xml', 'xsl', 'xsd',
        'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'hh', 'hxx', 'inl', 'ipp', 'cs', 'vb', 'fs', 'fsx', 'fsi',
        'java', 'kt', 'kts', 'scala', 'groovy', 'gradle', 'clj', 'cljs', 'cljc', 'edn',
        'go', 'rs', 'zig', 'nim', 'cr', 'swift', 'm', 'mm', 'dart',
        'php', 'rb', 'erb', 'pl', 'pm', 'lua', 'r', 'rmd', 'jl',
        'ex', 'exs', 'erl', 'hrl', 'hs', 'lhs', 'ml', 'mli',
        's', 'asm', 'nasm', 'v', 'sv', 'vhdl', 'sol', 'vy', 'move', 'cairo',
        'sh', 'bash', 'zsh', 'fish', 'ksh', 'csh', 'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'awk', 'sed', 'jq',
        # Build, project, DevOps, IaC & config
        'cmake', 'mk', 'mak', 'ninja', 'bazel', 'bzl', 'sbt', 'cabal', 'podspec', 'gemspec', 'nuspec',
        'sln', 'csproj', 'vbproj', 'fsproj', 'vcxproj', 'pbxproj',
        'toml', 'ini', 'cfg', 'conf', 'config', 'properties', 'env', 'plist', 'reg', 'inf', 'desktop',
        'service', 'socket', 'timer', 'target', 'mount', 'mobileconfig',
        'tf', 'tfvars', 'hcl', 'nomad', 'nix', 'dhall', 'cue', 'dockerfile', 'containerfile',
        'lock', 'sum', 'mod', 'diff', 'patch', 'log', 'trace', 'prof', 'lcov', 'har', 'pcap', 'pcapng',
        # Dotfile suffixes (when leading dot is preserved by sanitize_filename)
        'gitignore', 'gitattributes', 'gitmodules', 'dockerignore', 'editorconfig',
        'npmrc', 'nvmrc', 'yarnrc', 'babelrc', 'eslintrc', 'prettierrc', 'stylelintrc', 'browserslistrc',
        'htaccess', 'htpasswd', 'bashrc', 'zshrc', 'bash_profile', 'zprofile', 'profile',
        'vimrc', 'flake8', 'pylintrc', 'clang-format', 'clang-tidy',
        # APIs, schemas, databases, BI & ML data
        'proto', 'thrift', 'avsc', 'fbs', 'graphql', 'gql', 'prisma',
        'sql', 'psql', 'plsql', 'ddl', 'dml',
        'db', 'sqlite', 'sqlite3', 'mdb', 'accdb', 'mdf', 'ldf',
        'frm', 'ibd', 'myd', 'myi', 'csv', 'tsv', 'json', 'jsonc', 'json5', 'jsonl', 'ndjson', 'bson',
        'parquet', 'feather', 'arrow', 'avro', 'orc', 'msgpack', 'cbor',
        'yml', 'yaml', 'pbix', 'pbit', 'pbip', 'twbx', 'twb', 'hyper', 'tds',
        'npy', 'npz', 'h5', 'hdf5', 'pt', 'pth', 'onnx', 'safetensors', 'gguf', 'ckpt', 'pkl', 'pickle', 'joblib',
        # Certificates, keys & cryptographic signatures
        'pem', 'crt', 'cer', 'der', 'key', 'pub', 'csr', 'p12', 'pfx', 'jks', 'keystore',
        'gpg', 'asc', 'sig', 'sha256', 'sha512', 'md5'
    }

    ALLOWED_FILENAMES = {
        # Extensionless developer & build files
        'dockerfile', 'containerfile', 'makefile', 'gnumakefile', 'justfile',
        'procfile', 'vagrantfile', 'jenkinsfile', 'gemfile', 'rakefile',
        'podfile', 'brewfile', 'cartfile', 'fastfile', 'appfile', 'codeowners',
        'license', 'notice', 'authors', 'changelog', 'readme',
        # Common dotfiles
        '.gitignore', '.gitattributes', '.gitmodules', '.dockerignore', '.editorconfig',
        '.npmrc', '.nvmrc', '.yarnrc', '.babelrc', '.eslintrc', '.prettierrc',
        '.stylelintrc', '.browserslistrc', '.env', '.htaccess', '.htpasswd',
        '.bashrc', '.zshrc', '.bash_profile', '.zprofile', '.profile',
        '.vimrc', '.flake8', '.pylintrc', '.clang-format', '.clang-tidy'
    }

    MDNS_DOMAIN = 'portus.local'


load_dotenv('secrets.env')
_env_pin = os.getenv('PIN')
if not _env_pin or not _env_pin.strip():
    raise RuntimeError("CRITICAL: PIN environment variable is missing or empty in secrets.env.")

VALID_PIN_STR = str(_env_pin).strip()
_session_secret_key = secrets.token_hex(32)
_server_instance_id = uuid.uuid4().hex

# Brute-force protection state (Per IP)
_auth_lock = threading.Lock()
_auth_tracking = {} # Maps client_ip -> {'failures': int, 'lockout_until': float}


def _configure_pqc_ssl_context(ssl_context: ssl.SSLContext) -> bool:
    """Configures hybrid post-quantum TLS 1.3 key exchange with classical fallback."""
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    if hasattr(ssl_context, 'set_groups'):
        try:
            ssl_context.set_groups(Config.TLS_GROUPS)
            return True
        except ssl.SSLError as e:
            print(f"Warning: Could not configure PQC TLS groups ({Config.TLS_GROUPS}): {e}")
    return False


def _get_lockout_payload(client_ip: str, now: Optional[float] = None) -> dict:
    """Returns authoritative per-IP lockout status metadata."""
    current_time = time.time() if now is None else now
    with _auth_lock:
        track = _auth_tracking.get(client_ip)
        lockout_until = float(track['lockout_until']) if track else 0.0

    if current_time < lockout_until:
        return {
            'locked_out': True,
            'lockout_until': lockout_until,
            'remaining_seconds': max(0.0, lockout_until - current_time),
            'server_time': current_time,
        }
    return {
        'locked_out': False,
        'lockout_until': 0.0,
        'remaining_seconds': 0.0,
        'server_time': current_time,
    }


# ------------------------------
# GLOBAL STATE MANAGEMENT
# ------------------------------

_cleanup_done = False
_cleanup_lock = threading.Lock()

_mdns_state = {
    'zeroconf': None,
    'service_info': None,
    'registered': False,
    'lock': threading.Lock()
}

_active_uploads: dict = {}
_active_uploads_lock = threading.Lock()

_chunk_uploads: dict = {}
_chunk_uploads_lock = threading.Lock()
_dest_file_lock = threading.Lock()

_sse_clients: set = set()
_sse_clients_lock = threading.Lock()
_server_shutting_down = False

_files_state = {
    'last_modified': time.time(),
    'files_hash': ''
}
_files_state_lock = threading.Lock()


os.makedirs(Config.SHARED_FILES_FOLDER, exist_ok=True)
os.chmod(Config.SHARED_FILES_FOLDER, 0o755)
os.makedirs(Config.TEMP_UPLOADS_FOLDER, exist_ok=True)

import concurrent.futures as _cf
_thread_pool = _cf.ThreadPoolExecutor(max_workers=50, thread_name_prefix='portus')
_upload_semaphore: asyncio.Semaphore


# ------------------------------
# SSE UTILITIES
# ------------------------------

def send_sse_event(event: str, data: str = '') -> None:
    message = f"event: {event}\ndata: {data}\n\n"
    with _sse_clients_lock:
        for q in list(_sse_clients):
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:
                pass
            except Exception:
                pass


# ------------------------------
# mDNS SERVICE MANAGEMENT
# ------------------------------

def _get_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
        s.close()
        if local_ip:
            return local_ip
    except Exception:
        pass

    try:
        hostname = socket.gethostname()
        return socket.gethostbyname(hostname)
    except Exception:
        return None


def register_mdns_service(port: int = Config.PORT, use_https: bool = True) -> None:
    try:
        with _mdns_state['lock']:
            addresses = []
            local_ip = _get_local_ip()
            if local_ip and local_ip != '127.0.0.1':
                try:
                    addresses.append(socket.inet_aton(local_ip))
                except Exception:
                    pass

            if not addresses:
                addresses.append(socket.inet_aton('127.0.0.1'))

            service_type = '_https._tcp.local.' if use_https else '_http._tcp.local.'
            service_name = f"Portus.{service_type}"

            service_info = ServiceInfo(
                service_type,
                service_name,
                addresses=addresses,
                port=port,
                properties={
                    'path': '/',
                    'version': '1.0',
                },
                server=f"{Config.MDNS_DOMAIN}.",
            )

            _mdns_state['zeroconf'] = Zeroconf()
            _mdns_state['zeroconf'].register_service(service_info)
            _mdns_state['service_info'] = service_info
            _mdns_state['registered'] = True

            print(f"mDNS service registered at: https://{Config.MDNS_DOMAIN}:{port}")

    except Exception as e:
        print(f"\nmDNS registration warning: {e}")
        print(f"  Kindly ensure your network supports mDNS")
        _mdns_state['registered'] = False


def unregister_mdns_service() -> None:
    try:
        with _mdns_state['lock']:
            if _mdns_state['registered'] and _mdns_state['zeroconf'] and _mdns_state['service_info']:
                try:
                    _mdns_state['zeroconf'].unregister_service(_mdns_state['service_info'])
                    _mdns_state['zeroconf'].close()
                    _mdns_state['registered'] = False
                    _mdns_state['service_info'] = None
                    _mdns_state['zeroconf'] = None
                    print("mDNS service unregistered.")
                except Exception as e:
                    print(f"Warning: Error unregistering mDNS service: {e}")
    except Exception as e:
        print(f"Warning: Error in unregister_mdns_service: {e}")


# ------------------------------
# FILE STATE TRACKING
# ------------------------------

def get_files_hash() -> str:
    try:
        files = sorted(os.listdir(Config.SHARED_FILES_FOLDER))
        files_info = []
        for filename in files:
            filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)
            if os.path.isfile(filepath):
                mtime = os.path.getmtime(filepath)
                size = os.path.getsize(filepath)
                files_info.append(f"{filename}:{mtime}:{size}")
        return hashlib.md5('|'.join(files_info).encode()).hexdigest()
    except Exception:
        return ''


def update_files_state() -> None:
    with _files_state_lock:
        _files_state['files_hash'] = get_files_hash()
        _files_state['last_modified'] = time.time()


# ------------------------------
# AUTHENTICATION & AUTHORIZATION
# ------------------------------

def auth_required(request: Request) -> dict:
    session = request.session
    if not session.get('authenticated'):
        raise HTTPException(status_code=401, detail={'error': 'Authentication required'})

    last_activity = session.get('last_activity')
    if last_activity:
        last_activity_time = datetime.fromisoformat(last_activity)
        if datetime.now() - last_activity_time > timedelta(minutes=Config.SESSION_TIMEOUT_MINUTES):
            session.clear()
            raise HTTPException(
                status_code=401,
                detail={'error': 'Session timeout', 'timeout': True}
            )

    session['last_activity'] = datetime.now().isoformat()
    return session


def auth_required_readonly(request: Request) -> dict:
    session = request.session
    if not session.get('authenticated'):
        raise HTTPException(status_code=401, detail={'error': 'Authentication required'})

    last_activity = session.get('last_activity')
    if last_activity:
        if datetime.now() - datetime.fromisoformat(last_activity) > timedelta(minutes=Config.SESSION_TIMEOUT_MINUTES):
            session.clear()
            raise HTTPException(
                status_code=401,
                detail={'error': 'Session timeout', 'timeout': True}
            )

    return session


# ------------------------------
# FILE UTILITIES
# ------------------------------

def allowed_file(filename: Optional[str]) -> bool:
    if not filename:
        return False
    lower_name = filename.lower()
    if lower_name in Config.ALLOWED_FILENAMES:
        return True
    return '.' in lower_name and lower_name.rsplit('.', 1)[1] in Config.ALLOWED_EXTENSIONS


_WINDOWS_RESERVED_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
}


def sanitize_filename(filename: Optional[str]) -> str:
    """
    Preserves human-readable and Unicode filenames (spaces, parentheses, #, etc.)
    while blocking path traversal, control/header injection, XSS-prone chars, and
    OS-invalid or Windows reserved device names.
    """
    if filename is None:
        return ''

    # Reject path separators or control characters (including \r, \n, \x00) outright
    if any(sep in filename for sep in ('/', '\\')) or any(ord(ch) < 32 or ord(ch) == 127 for ch in filename):
        return ''

    cleaned = filename.strip().rstrip('. ')
    if not cleaned or cleaned in {'.', '..'}:
        return ''

    # Strip characters disallowed on Windows/NTFS or unsafe in unescaped HTML attributes
    cleaned = re.sub(r'[<>:"|?*]', '_', cleaned).rstrip('. ')
    if not cleaned or cleaned in {'.', '..'}:
        return ''

    # Neutralize Windows reserved device names across single and multi-part extensions (e.g., CON, NUL, COM1, CON.tar.gz)
    first_label = cleaned.split('.', 1)[0]
    if first_label.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = f'_{cleaned}'

    # Enforce filesystem filename length limit (255 bytes in UTF-8)
    while len(cleaned.encode('utf-8')) > 255:
        stem, ext = os.path.splitext(cleaned)
        if len(stem) <= 1:
            return ''
        cleaned = f'{stem[:-1]}{ext}'

    return cleaned


def _build_content_disposition(disposition: str, filename: str) -> str:
    """Builds an RFC 8187 Content-Disposition header supporting full UTF-8 filenames safely."""
    ascii_fallback = re.sub(r'[^\x20-\x7e]|["\\]', '_', filename) or 'download'
    utf8_encoded = quote(filename, safe='', encoding='utf-8')
    return f'{disposition}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_encoded}'


def validate_file_path(filepath: str) -> bool:
    """Securely verifies that the resolved filepath resides strictly within the shared folder."""
    if not os.path.exists(filepath) or not os.path.isfile(filepath):
        return False
    
    allowed_dir = os.path.abspath(Config.SHARED_FILES_FOLDER)
    target_path = os.path.abspath(filepath)
    
    try:
        return os.path.commonpath([allowed_dir, target_path]) == allowed_dir
    except ValueError:
        return False


def save_file_with_hash(file_storage, filepath: str, upload_id: str):
    sha256_hash = hashlib.sha256()
    total_bytes = 0
    try:
        with open(filepath, 'wb') as f:
            while True:
                with _active_uploads_lock:
                    if upload_id in _active_uploads:
                        if _active_uploads[upload_id].get('cancelled'):
                            return None, total_bytes
                    else:
                        break

                chunk = file_storage.read(Config.UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break

                sha256_hash.update(chunk)
                f.write(chunk)
                total_bytes += len(chunk)

                with _active_uploads_lock:
                    if upload_id in _active_uploads:
                        _active_uploads[upload_id]['bytes_written'] = total_bytes

        return sha256_hash.hexdigest(), total_bytes
    except Exception as e:
        raise e


def cleanup_temp_uploads(shutdown: bool = False) -> None:
    with _chunk_uploads_lock:
        active_temps = {info['temp_path'] for info in _chunk_uploads.values()}
        if shutdown:
            for info in _chunk_uploads.values():
                fh = info.get('file_handle')
                if fh:
                    try:
                        fh.close()
                    except Exception:
                        pass

    temp_dir = os.path.abspath(Config.TEMP_UPLOADS_FOLDER)
    try:
        if not os.path.isdir(temp_dir):
            return

        for name in os.listdir(temp_dir):
            full_path = os.path.join(temp_dir, name)
            if not shutdown and full_path in active_temps:
                continue
            
            try:
                if os.path.isfile(full_path) or os.path.islink(full_path):
                    os.remove(full_path)
                elif os.path.isdir(full_path):
                    shutil.rmtree(full_path, ignore_errors=True)
            except Exception:
                continue
    except Exception:
        pass


def init_chunk_upload(filename: str, total_size: int) -> str:
    upload_id = uuid.uuid4().hex
    temp_path = os.path.join(Config.TEMP_UPLOADS_FOLDER, f"{upload_id}.part")

    try:
        if os.path.exists(temp_path):
            os.remove(temp_path)
    except Exception:
        pass

    fh = open(temp_path, 'wb')

    with _chunk_uploads_lock:
        _chunk_uploads[upload_id] = {
            'filename': filename,
            'total_size': int(total_size),
            'temp_path': temp_path,
            'file_handle': fh,
            'sha256': hashlib.sha256(),
            'bytes_hashed': 0,
            'last_activity': time.time(),
            'lock': threading.Lock()
        }

    return upload_id


def append_chunk(upload_id: str, offset: int, data: bytes):
    with _chunk_uploads_lock:
        info = _chunk_uploads.get(upload_id)
        
    if not info:
        return False, 'Invalid upload_id'

    upload_lock = info['lock']
    with upload_lock:
        with _chunk_uploads_lock:
            if upload_id not in _chunk_uploads:
                return False, 'Upload cancelled'

        info['last_activity'] = time.time()
        total_size = info['total_size']
        if offset < 0 or offset > total_size:
            return False, 'Invalid offset'
            
        fh = info['file_handle']
        try:
            fh.seek(offset)
            fh.write(data)
            fh.flush()
        except Exception as e:
            return False, str(e)

        if offset == info['bytes_hashed']:
            info['sha256'].update(data)
            info['bytes_hashed'] += len(data)
        elif offset > info['bytes_hashed']:
            return False, 'Non-sequential chunk detected'

        current_size = os.path.getsize(info['temp_path']) if os.path.exists(info['temp_path']) else 0
        return True, {
            'received': current_size,
            'total': total_size,
            'bytes_hashed': info['bytes_hashed']
        }


def finalize_chunk_upload(upload_id: str):
    with _chunk_uploads_lock:
        info = _chunk_uploads.get(upload_id)
        if not info:
            return False, 'Invalid upload_id', None

    upload_lock = info['lock']
    with upload_lock:
        with _chunk_uploads_lock:
            if upload_id not in _chunk_uploads:
                return False, 'Upload cancelled', None

        filename = info['filename']
        total_size = info['total_size']
        temp_path = info['temp_path']
        sha256 = info['sha256']
        bytes_hashed = info['bytes_hashed']
        fh = info.get('file_handle')

        if not os.path.exists(temp_path):
            return False, 'Temporary file missing', None

        current_size = os.path.getsize(temp_path)
        if current_size != total_size:
            return False, 'Upload incomplete', None
        if bytes_hashed != total_size:
            return False, 'Hash not fully computed', None

        if fh:
            try:
                fh.close()
            except Exception:
                pass

        with _dest_file_lock:
            base_filename = filename
            counter = 1
            dest_path = os.path.join(Config.SHARED_FILES_FOLDER, filename)
            while os.path.exists(dest_path):
                name, ext = os.path.splitext(base_filename)
                filename = f"{name}_{counter}{ext}"
                dest_path = os.path.join(Config.SHARED_FILES_FOLDER, filename)
                counter += 1

            try:
                shutil.move(temp_path, dest_path)
            except Exception as e:
                return False, str(e), None

        file_hash = sha256.hexdigest()

        with _chunk_uploads_lock:
            _chunk_uploads.pop(upload_id, None)

        return True, None, {
            'filename': filename,
            'size': total_size,
            'hash': file_hash,
            'path': dest_path
        }


def cleanup_aborted_upload(upload_id: str):
    """Safely cleans up orphaned chunk temporary files if an upload is cancelled or network drops."""
    with _chunk_uploads_lock:
        info = _chunk_uploads.pop(upload_id, None)
        
    if not info:
        return
        
    with info['lock']:
        fh = info.get('file_handle')
        if fh:
            try:
                fh.close()
            except Exception:
                pass
            
        temp_path = info.get('temp_path')
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except Exception:
                pass


def _sweep_zombies_sync():
    """Synchronous worker to clear out stale chunk files without blocking the event loop."""
    now = time.time()
    to_delete = []
    with _chunk_uploads_lock:
        for uid, info in list(_chunk_uploads.items()):
            # If no chunk received in 10 minutes, reap it
            if now - info.get('last_activity', now) > 600:
                to_delete.append((uid, info))
                del _chunk_uploads[uid]
                
    for uid, info in to_delete:
        with info['lock']:
            fh = info.get('file_handle')
            if fh:
                try:
                    fh.close()
                except Exception:
                    pass
            temp_path = info.get('temp_path')
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass


async def _zombie_sweeper():
    """Background task to reap orphaned chunk uploads if a client drops off silently."""
    while not _server_shutting_down:
        await asyncio.sleep(60)
        await asyncio.to_thread(_sweep_zombies_sync)


# ------------------------------
# FIREWALL & CLEANUP MANAGEMENT
# ------------------------------

def open_firewall_port(port: int = Config.PORT) -> None:
    system = platform.system()
    try:
        if system == 'Linux':
            subprocess.run(['sudo', 'ufw', 'allow', str(port)], check=False)
            print("Firewall port opened (Linux/UFW)")
            print("-" * 60 + "\n")
        elif system == 'Windows':
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Portus File Share',
                'dir=in', 'action=allow', 'protocol=TCP',
                f'localport={port}'
            ], check=False, capture_output=True)
            print("Firewall port opened (Windows)")
            print("-" * 60 + "\n")
        else:
            if system == 'Darwin':
                print("macOS: You may need to manually allow the connection in: "
                      "Apple menu > System Settings > Network > Firewall")
                print("-" * 60 + "\n")
            else:
                print(f"Unknown OS for Portus server: ({system})\nPlease manually configure firewall for port {port}")
                print("-" * 60 + "\n")
    except Exception as e:
        print(f"Could not automatically open firewall port: {e}")
        print(f"Please manually allow port {port} in your firewall settings")
        print("-" * 60 + "\n")


def close_firewall_port(port: int = Config.PORT) -> None:
    global _cleanup_done, _server_shutting_down
    _server_shutting_down = True

    with _cleanup_lock:
        if _cleanup_done:
            return
        _cleanup_done = True

    try: cleanup_temp_uploads(shutdown=True)
    except Exception: pass
    
    try:
        with _chunk_uploads_lock:
            _chunk_uploads.clear()
    except Exception: pass
    
    unregister_mdns_service()

    system = platform.system()
    try:
        if system == 'Linux':
            subprocess.run(
                ['sudo', 'ufw', 'delete', 'allow', str(port)],
                input='y\n', text=True, check=False
            )
            print("Firewall rule removed (Linux/UFW)")
            print("-" * 60 + "\n")
        elif system == 'Windows':
            subprocess.run([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                'name=Portus File Share'
            ], check=False, capture_output=True)
            print("Firewall rule removed (Windows)")
            print("-" * 60 + "\n")
        else:
            if system == 'Darwin':
                print("macOS: Firewall rules persist.\nNo action needed.")
                print("Exiting the application.")
                print("-" * 60 + "\n")
            else:
                print("""Unknown OS for the Portus server: Firewall rules may persist.
                      \nPlease proceed accordingly after after server shut down.""")
                print("-" * 60 + "\n")
    except Exception as e:
        print(f"Could not close firewall port: {e}")
        print("-" * 60 + "\n")


# ------------------------------
# FASTAPI APPLICATION SETUP
# ------------------------------

_use_https: bool = (
    os.path.exists(Config.CERT_FILE) and
    os.path.exists(Config.KEY_FILE)
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _upload_semaphore, _server_shutting_down

    loop = asyncio.get_running_loop()
    loop.set_default_executor(_thread_pool)
    loop.set_exception_handler(_custom_asyncio_exception_handler)
    _upload_semaphore = asyncio.Semaphore(Config.MAX_CONCURRENT_UPLOADS)
    
    update_files_state()
    asyncio.create_task(_zombie_sweeper())

    print("\n" + "-" * 60)
    print("Portus | Secure LAN File Sharing")
    print("-" * 60)
    
    use_https = _use_https
    protocol = "https" if use_https else "http"
    host_addr = f"{protocol}://{Config.MDNS_DOMAIN}:{Config.PORT}"

    if use_https:
        print("\nHTTPS mode enabled (SSL certificates found)")
    else:
        print("\nRunning in HTTP mode (no SSL certificates)")
        print("   To enable HTTPS: run 'python Portus_SSL_genny.py' first.")

    print("\nTO ACCESS FROM DEVICES ON YOUR NETWORK VISIT:")
    print(f"   {host_addr}")

    if not use_https:
        print("\niOS/HTTPS-ONLY BROWSERS error:")
        print("   If you get 'HTTPS-Only' errors on iOS:")
        print("     Please run 'python Portus_SSL_genny.py' to enable HTTPS")
    else:
        print("\niOS USERS NOTE:")
        print("   Your browser(s) will show a security warning for this self-signed certificate.")
        print("   Tap 'Show Details' → 'visit this website' to continue.")

    print(f"\nCLIENT SESSION TIMES OUT AFTER: {Config.SESSION_TIMEOUT_MINUTES} minutes of inactivity")
    
    register_mdns_service(port=Config.PORT, use_https=use_https)
    open_firewall_port()

    try:
        yield
    finally:
        if not _server_shutting_down:
            _server_shutting_down = True
            send_sse_event(
                'shutdown',
                'Server shutting down. Please log in again when it restarts.'
            )
            try:
                await asyncio.shield(asyncio.sleep(0.5))
            except (asyncio.CancelledError, Exception):
                pass
        close_firewall_port()


app = FastAPI(title="Portus", lifespan=lifespan)


class _ShutdownGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and _server_shutting_down:
            while True:
                message = await receive()
                if message["type"] == "http.request" and not message.get("more_body", False):
                    break
            await send({
                "type": "http.response.start",
                "status": 503,
                "headers": [
                    (b"content-length", b"0"),
                    (b"x-shutdown-reason", b"Server is shutting down"),
                ],
            })
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return
        await self.app(scope, receive, send)

app.add_middleware(_ShutdownGuard)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    if isinstance(exc.detail, dict):
        return JSONResponse(exc.detail, status_code=exc.status_code)
    return JSONResponse({'error': str(exc.detail)}, status_code=exc.status_code)


app.add_middleware(
    SessionMiddleware,
    secret_key=_session_secret_key,
    max_age=int(Config.PERMANENT_SESSION_LIFETIME.total_seconds()),
    https_only=_use_https,
    same_site='lax'
)


# ------------------------------
# ROUTES - STATIC & BASIC
# ------------------------------

@app.get('/')
async def index():
    path = os.path.join('templates', 'Portus.html')
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            content = f.read()
        return Response(content=content, media_type='text/html')
    
    raise HTTPException(status_code=404, detail='Portus.html not found')


# ------------------------------
# ROUTES - SERVER-SENT EVENTS (SSE)
# ------------------------------

@app.get('/events')
async def sse_stream():
    async def event_generator() -> AsyncGenerator[str, None]:
        q: asyncio.Queue = asyncio.Queue()
        with _sse_clients_lock:
            _sse_clients.add(q)
        try:
            yield 'event: connected\ndata: Connected to server\n\n'
            yield 'retry: 5000\n\n'
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=10.0)
                except asyncio.TimeoutError:
                    if _server_shutting_down:
                        break
                    yield ': keep-alive\n\n'
                    continue

                if msg is None:
                    break
                yield str(msg)
        except asyncio.CancelledError:
            pass
        finally:
            with _sse_clients_lock:
                _sse_clients.discard(q)

    return StreamingResponse(
        event_generator(),
        media_type='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive'
        }
    )


# ------------------------------
# ROUTES - AUTHENTICATION & SESSION
# ------------------------------

@app.post('/auth')
async def authenticate(request: Request):
    client_ip = request.client.host if request.client else 'unknown'
    now = time.time()
    
    # Check IP-based brute-force lockout
    with _auth_lock:
        track = _auth_tracking.setdefault(client_ip, {'failures': 0, 'lockout_until': 0.0})
        if now < track['lockout_until']:
            remaining_seconds = max(0.0, track['lockout_until'] - now)
            remaining_mins = int(remaining_seconds / 60) + 1
            return JSONResponse({
                'success': False, 
                'error': f'Too many failed attempts. Please wait {remaining_mins} minute(s).',
                'locked_out': True,
                'lockout_until': float(track['lockout_until']),
                'remaining_seconds': remaining_seconds,
                'server_time': now,
            }, status_code=429)

    try:
        data = await request.json()
        submitted_pin = str(data.get('pin', '')).strip()

        # Constant-time comparison mitigates timing attacks
        if secrets.compare_digest(submitted_pin, VALID_PIN_STR):
            with _auth_lock:
                _auth_tracking[client_ip] = {'failures': 0, 'lockout_until': 0.0}
            
            request.session['authenticated'] = True
            request.session['last_activity'] = datetime.now().isoformat()
            timeout_seconds = float(Config.SESSION_TIMEOUT_MINUTES * 60)
            return JSONResponse({
                'success': True,
                'session_timeout_seconds': timeout_seconds,
                'session_remaining_seconds': timeout_seconds,
            }, status_code=200)
        else:
            with _auth_lock:
                track['failures'] += 1
                # Progressive lockout: 5th=1m, 6th=3m, 7th=5m, 8th=10m, 9th+=17m
                lockout_tiers = {5: 1, 6: 3, 7: 5, 8: 10}
                lockout_mins = lockout_tiers.get(track['failures'], 17 if track['failures'] >= 9 else 0)
                if lockout_mins > 0:
                    track['lockout_until'] = now + (lockout_mins * 60)
            
            # Artificial delay as a secondary defense mechanism
            await asyncio.sleep(2)
            lockout_info = _get_lockout_payload(client_ip)
            return JSONResponse({
                'success': False,
                'error': 'Invalid PIN',
                **lockout_info,
            }, status_code=401)
            
    except Exception:
        with _auth_lock:
            track['failures'] += 1
            lockout_tiers = {5: 1, 6: 3, 7: 5, 8: 10}
            lockout_mins = lockout_tiers.get(track['failures'], 17 if track['failures'] >= 9 else 0)
            if lockout_mins > 0:
                track['lockout_until'] = now + (lockout_mins * 60)
                
        await asyncio.sleep(2)
        lockout_info = _get_lockout_payload(client_ip)
        return JSONResponse({
            'success': False,
            'error': 'Invalid PIN',
            **lockout_info,
        }, status_code=401)

@app.get('/check-auth')
async def check_auth_status(request: Request):
    session = request.session
    authenticated = session.get('authenticated', False)
    session_remaining_seconds = 0.0

    if authenticated:
        last_activity = session.get('last_activity')
        if last_activity:
            elapsed = datetime.now() - datetime.fromisoformat(last_activity)
            if elapsed > timedelta(minutes=Config.SESSION_TIMEOUT_MINUTES):
                session.clear()
                authenticated = False
            else:
                session_remaining_seconds = max(
                    0.0,
                    Config.SESSION_TIMEOUT_MINUTES * 60 - elapsed.total_seconds()
                )
        else:
            session_remaining_seconds = float(Config.SESSION_TIMEOUT_MINUTES * 60)

    client_ip = request.client.host if request.client else 'unknown'
    lockout_info = _get_lockout_payload(client_ip)

    return JSONResponse({
        'authenticated': authenticated,
        'instance_id': _server_instance_id,
        'session_timeout_seconds': float(Config.SESSION_TIMEOUT_MINUTES * 60),
        'session_remaining_seconds': session_remaining_seconds,
        **lockout_info,
    }, status_code=200)


@app.post('/logout')
async def logout(request: Request):
    request.session.clear()
    return JSONResponse({'success': True, 'message': 'Logged out successfully'}, status_code=200)


@app.post('/register-activity')
async def register_activity(
    request: Request,
    session: dict = Depends(auth_required)
):
    request.session['last_activity'] = datetime.now().isoformat()
    timeout_seconds = float(Config.SESSION_TIMEOUT_MINUTES * 60)
    return JSONResponse({
        'success': True,
        'session_timeout_seconds': timeout_seconds,
        'session_remaining_seconds': timeout_seconds,
    }, status_code=200)


# ------------------------------
# ROUTES - FILE TRACKING & NOTIFICATIONS
# ------------------------------

@app.get('/check-changes')
async def check_changes(session: dict = Depends(auth_required_readonly)):
    with _files_state_lock:
        return JSONResponse({
            'files_hash': _files_state['files_hash'],
            'last_modified': _files_state['last_modified']
        }, status_code=200)


@app.post('/notify-change')
async def notify_change(session: dict = Depends(auth_required)):
    await asyncio.to_thread(update_files_state)
    return JSONResponse({'success': True}, status_code=200)


# ------------------------------
# ROUTES - FILE OPERATIONS
# ------------------------------

def _reserve_unique_upload_path(base_filename: str) -> tuple[str, str]:
    """Atomically claims a unique destination path in Portus_Dock for concurrent uploads."""
    with _dest_file_lock:
        filename = base_filename
        counter = 1
        filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)
        while os.path.exists(filepath):
            name, ext = os.path.splitext(base_filename)
            filename = f"{name}_{counter}{ext}"
            filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)
            counter += 1
        with open(filepath, 'xb'):
            pass
        return filename, filepath


@app.post('/upload')
async def upload_files(
    request: Request,
    file: List[UploadFile] = File(...),
    session: dict = Depends(auth_required)
):
    """Handles legacy single or multiple file uploads."""
    if not file or all(f.filename == '' for f in file):
        return JSONResponse({'error': 'No file selected'}, status_code=400)

    uploaded_files = []
    errors = []

    async with _upload_semaphore:
        for f in file:
            if not f.filename:
                continue

            filename = sanitize_filename(f.filename)
            if not filename:
                errors.append({'filename': f.filename, 'error': 'Invalid filename format'})
                continue

            if not allowed_file(filename):
                ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else 'No extension'
                errors.append({'filename': filename, 'error': f'File type (.{ext}) not supported!'})
                continue

            try:
                filename, filepath = await asyncio.to_thread(_reserve_unique_upload_path, filename)
            except Exception as e:
                errors.append({'filename': f.filename, 'error': str(e)})
                continue

            upload_id = f"{filename}-{time.time()}"

            try:
                with _active_uploads_lock:
                    _active_uploads[upload_id] = {
                        'filename': filename,
                        'start_time': time.time(),
                        'bytes_written': 0,
                        'cancelled': False
                    }

                file_hash, total_bytes = await asyncio.to_thread(
                    save_file_with_hash, f.file, filepath, upload_id
                )

                with _active_uploads_lock:
                    _active_uploads.pop(upload_id, None)

                if file_hash is None:
                    if os.path.exists(filepath):
                        os.remove(filepath)
                    errors.append({'filename': f.filename, 'error': 'Upload cancelled'})
                    continue

                uploaded_files.append({
                    'filename': filename,
                    'original_filename': f.filename,
                    'size': total_bytes,
                    'hash': file_hash
                })

            except Exception as e:
                with _active_uploads_lock:
                    _active_uploads.pop(upload_id, None)

                if os.path.exists(filepath):
                    try:
                        os.remove(filepath)
                    except Exception:
                        pass

                errors.append({'filename': f.filename, 'error': str(e)})

    if uploaded_files:
        await asyncio.to_thread(update_files_state)
        await asyncio.to_thread(cleanup_temp_uploads)

    response_body = {
        'uploaded': uploaded_files,
        'message': 'No files uploaded' if not uploaded_files
                   else f'{len(uploaded_files)} file(s) uploaded successfully.'
    }
    if errors:
        response_body['errors'] = errors

    return JSONResponse(response_body, status_code=200)


@app.post('/upload-init')
async def upload_init(request: Request, session: dict = Depends(auth_required)):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({'error': 'Invalid JSON'}, status_code=400)

    filename = (data or {}).get('filename', '')
    total_size = (data or {}).get('size', 0)

    if not filename:
        return JSONResponse({'error': 'Filename is required'}, status_code=400)
    
    # Strictly validate and sanitize the filename before generating an upload ID
    safe_name = sanitize_filename(filename)
    if not safe_name:
        return JSONResponse({'error': 'Invalid filename format'}, status_code=400)

    try:
        total_size = int(total_size)
    except (TypeError, ValueError):
        return JSONResponse({'error': 'Invalid size'}, status_code=400)
    if total_size <= 0:
        return JSONResponse({'error': 'Invalid size'}, status_code=400)
        
    if not allowed_file(safe_name):
        ext = safe_name.rsplit('.', 1)[1].lower() if '.' in safe_name else 'No extension'
        return JSONResponse({'error': f'File type (.{ext}) not allowed!'}, status_code=400)

    upload_id = await asyncio.to_thread(init_chunk_upload, safe_name, total_size)
    return JSONResponse({'upload_id': upload_id}, status_code=200)


@app.post('/upload-chunk')
async def upload_chunk_route(
    request: Request,
    upload_id: str = Query(...),
    offset: int = Query(...),
    session: dict = Depends(auth_required_readonly)
):
    if not upload_id:
        return JSONResponse({'error': 'upload_id is required'}, status_code=400)

    try:
        # Reject obvious oversized payloads immediately using header hints
        content_length = request.headers.get('content-length')
        max_allowed_bytes = Config.UPLOAD_CHUNK_SIZE + (1 * 1024 * 1024) # Chunk + 1MB buffer
        
        if content_length and int(content_length) > max_allowed_bytes:
             return JSONResponse({'error': 'Chunk size exceeds maximum allowed'}, status_code=413)
        
        # Safely consume stream to prevent memory exhaustion (DoS) attacks
        chunk_data = b''
        async for chunk in request.stream():
            chunk_data += chunk
            if len(chunk_data) > max_allowed_bytes:
                return JSONResponse({'error': 'Chunk payload too large'}, status_code=413)

        if not chunk_data:
            return JSONResponse({'error': 'Empty chunk'}, status_code=400)

        ok, result = await asyncio.to_thread(append_chunk, upload_id, offset, chunk_data)
        if not ok:
            return JSONResponse({'error': result}, status_code=400)

        return JSONResponse(result, status_code=200)
    except asyncio.CancelledError:
        loop = asyncio.get_running_loop()
        loop.create_task(asyncio.to_thread(cleanup_aborted_upload, upload_id))
        raise
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=400)


@app.post('/upload-complete')
async def upload_complete(request: Request, session: dict = Depends(auth_required)):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({'error': 'Invalid JSON'}, status_code=400)

    upload_id = (data or {}).get('upload_id', '').strip()
    if not upload_id:
        return JSONResponse({'error': 'upload_id is required'}, status_code=400)

    try:
        ok, err, info = await asyncio.to_thread(finalize_chunk_upload, upload_id)
        if not ok or info is None:
            return JSONResponse({'error': (err or 'Finalization failed')}, status_code=400)

        await asyncio.to_thread(update_files_state)
        await asyncio.to_thread(cleanup_temp_uploads)

        return JSONResponse({
            'uploaded': [{
                'filename': info['filename'],
                'original_filename': info['filename'],
                'size': info['size'],
                'hash': info['hash']
            }],
            'message': 'File uploaded successfully (chunked)'
        }, status_code=200)
    except asyncio.CancelledError:
        loop = asyncio.get_running_loop()
        loop.create_task(asyncio.to_thread(cleanup_aborted_upload, upload_id))
        raise


@app.post('/cancel-upload')
async def cancel_upload(request: Request, session: dict = Depends(auth_required)):
    try:
        data = await request.json()
        filename = data.get('filename', '')
        upload_id = data.get('upload_id', '')

        if not filename and not upload_id:
            return JSONResponse({'error': 'No identifier provided'}, status_code=400)

        cancelled = False
        with _active_uploads_lock:
            for uid, info in _active_uploads.items():
                if (upload_id and uid == upload_id) or (filename and info['filename'] == filename):
                    info['cancelled'] = True
                    cancelled = True

        uids_to_cancel = []
        with _chunk_uploads_lock:
            if upload_id and upload_id in _chunk_uploads:
                uids_to_cancel.append(upload_id)
            elif filename:
                for uid, info in _chunk_uploads.items():
                    if info['filename'] == filename:
                        uids_to_cancel.append(uid)

        if uids_to_cancel:
            cancelled = True
            for uid in uids_to_cancel:
                await asyncio.to_thread(cleanup_aborted_upload, uid)

        if cancelled:
            return JSONResponse({'success': True, 'message': 'Upload cancelled'}, status_code=200)
        else:
            return JSONResponse({'error': 'Upload not found or already completed'}, status_code=404)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=500)


def _get_files_metadata_sync():
    """Synchronous worker to read file directory and build metadata safely off the event loop."""
    files = []
    for filename in os.listdir(Config.SHARED_FILES_FOLDER):
        filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)
        if os.path.isfile(filepath):
            mimetype, _ = mimetypes.guess_type(filepath)
            files.append({
                'name': filename,
                'size': os.path.getsize(filepath),
                'modified': datetime.fromtimestamp(
                    os.path.getmtime(filepath)
                ).strftime('%Y-%m-%d %H:%M:%S'),
                'type': mimetype or 'application/octet-stream'
            })
    files.sort(key=lambda x: x['modified'], reverse=True)
    return files


@app.get('/files')
async def list_files(session: dict = Depends(auth_required_readonly)):
    try:
        files = await asyncio.to_thread(_get_files_metadata_sync)
        return JSONResponse(files)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/view/{filename}')
async def view_file(filename: str, request: Request, session: dict = Depends(auth_required_readonly)):
    filename = sanitize_filename(filename)
    filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)

    if not validate_file_path(filepath):
        raise HTTPException(status_code=404)

    file_size = os.path.getsize(filepath)
    mimetype, _ = mimetypes.guess_type(filepath)
    media_type = mimetype or 'application/octet-stream'
    range_header = request.headers.get('Range')

    if not range_header:
        async def generate_full():
            async with aiofiles.open(filepath, 'rb') as f:
                while not _server_shutting_down:
                    chunk = await f.read(Config.DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk
                    await asyncio.sleep(0.003)

        return StreamingResponse(
            generate_full(),
            status_code=200,
            media_type=media_type,
            headers={
                'Accept-Ranges': 'bytes',
                'Content-Length': str(file_size),
                'Content-Disposition': _build_content_disposition('inline', filename),
            }
        )

    m = re.match(r'bytes=(\d+)-(\d*)', range_header)
    if not m:
        return Response(content='Invalid Range header', status_code=416)

    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else file_size - 1

    if start >= file_size or end >= file_size or start > end:
        return Response(
            content='Requested Range Not Satisfiable',
            status_code=416,
            headers={'Content-Range': f'bytes */{file_size}'}
        )

    length = end - start + 1

    if length <= 10240:
        async with aiofiles.open(filepath, 'rb') as f:
            await f.seek(start)
            probe_data = await f.read(length)
        return Response(
            content=probe_data,
            status_code=206,
            media_type=media_type,
            headers={
                'Content-Range': f'bytes {start}-{end}/{file_size}',
                'Accept-Ranges': 'bytes',
                'Content-Length': str(length),
                'Content-Disposition': _build_content_disposition('inline', filename),
            }
        )

    async def generate_range():
        async with aiofiles.open(filepath, 'rb') as f:
            await f.seek(start)
            remaining = length
            while remaining > 0:
                if _server_shutting_down:
                    raise asyncio.CancelledError()
                chunk = await f.read(min(Config.DOWNLOAD_CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
                await asyncio.sleep(0.003)

    return StreamingResponse(
        generate_range(),
        status_code=206,
        media_type=media_type,
        headers={
            'Content-Range': f'bytes {start}-{end}/{file_size}',
            'Accept-Ranges': 'bytes',
            'Content-Length': str(length),
            'Content-Disposition': _build_content_disposition('inline', filename),
            'Cache-Control': 'no-store',
        }
    )


@app.get('/files/{filename}')
async def download_file(
    filename: str,
    request: Request,
    session: dict = Depends(auth_required_readonly)
):
    filename = sanitize_filename(filename)
    filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)

    if not validate_file_path(filepath):
        raise HTTPException(status_code=404)

    file_size = os.path.getsize(filepath)
    range_header = request.headers.get('Range')

    if not range_header:
        async def generate_full():
            async with aiofiles.open(filepath, 'rb') as f:
                while True:
                    if _server_shutting_down:
                        raise asyncio.CancelledError()
                    chunk = await f.read(Config.DOWNLOAD_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk
                    await asyncio.sleep(0.003)

        return StreamingResponse(
            generate_full(),
            status_code=200,
            media_type='application/octet-stream',
            headers={
                'Accept-Ranges': 'bytes',
                'Content-Length': str(file_size),
                'Content-Disposition': _build_content_disposition('attachment', filename),
            }
        )

    m = re.match(r'bytes=(\d+)-(\d*)', range_header)
    if not m:
        return Response(content='Invalid Range header', status_code=416)

    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else file_size - 1

    if start >= file_size or end >= file_size or start > end:
        return Response(content='Requested Range Not Satisfiable', status_code=416)

    length = end - start + 1

    async def generate():
        async with aiofiles.open(filepath, 'rb') as f:
            await f.seek(start)
            remaining = length
            while remaining > 0:
                if _server_shutting_down:
                    raise asyncio.CancelledError()
                chunk = await f.read(min(Config.DOWNLOAD_CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
                await asyncio.sleep(0.003)

    return StreamingResponse(
        generate(),
        status_code=206,
        media_type='application/octet-stream',
        headers={
            'Content-Range': f'bytes {start}-{end}/{file_size}',
            'Accept-Ranges': 'bytes',
            'Content-Length': str(length),
            'Content-Disposition': _build_content_disposition('attachment', filename)
        }
    )


def _delete_file_sync(filepath: str):
    if os.path.exists(filepath):
        os.remove(filepath)


@app.delete('/files/{filename}')
async def delete_file(filename: str, session: dict = Depends(auth_required)):
    filename = sanitize_filename(filename)
    filepath = os.path.join(Config.SHARED_FILES_FOLDER, filename)

    if not validate_file_path(filepath):
        return JSONResponse({'error': 'File not found'}, status_code=404)

    try:
        await asyncio.to_thread(_delete_file_sync, filepath)
        await asyncio.to_thread(update_files_state)
        return JSONResponse({
            'success': True,
            'message': f'{filename} deleted successfully'
        }, status_code=200)
    except Exception as e:
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/health')
async def health():
    return JSONResponse({
        'status': 'ok',
        'instance_id': _server_instance_id
    }, status_code=200)


# ------------------------------
# ROUTES - THEME PREFERENCES
# ------------------------------

@app.api_route('/theme', methods=['GET', 'POST'])
async def theme(request: Request):
    if request.method == 'POST':
        data = await request.json()
        selected_theme = data.get('theme', 'dark')
        request.session['theme'] = selected_theme
        return JSONResponse({'success': True, 'theme': selected_theme}, status_code=200)
    else:
        return JSONResponse({'theme': request.session.get('theme', 'dark')}, status_code=200)


class _PortusServer(uvicorn.Server):
    async def shutdown(self, sockets=None):
        global _server_shutting_down
        if not _server_shutting_down:
            _server_shutting_down = True
            send_sse_event(
                'shutdown',
                'Server shutting down. Please log in again when it restarts.'
            )
            await asyncio.sleep(0.5)
        await super().shutdown(sockets=sockets)


# ------------------------------
# APPLICATION ENTRY POINT
# ------------------------------

if __name__ == '__main__':
    if platform.system() == 'Windows':
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    use_https = (
        os.path.exists(Config.CERT_FILE) and
        os.path.exists(Config.KEY_FILE)
    )

    ssl_kwargs: dict = {}
    if use_https:
        ssl_kwargs['ssl_certfile'] = Config.CERT_FILE
        ssl_kwargs['ssl_keyfile'] = Config.KEY_FILE

    uvicorn_config = uvicorn.Config(
        app,
        host=Config.HOST,
        port=Config.PORT,
        loop='asyncio',
        backlog=512,
        timeout_keep_alive=120,
        timeout_graceful_shutdown=8,
        limit_concurrency=200,
        h11_max_incomplete_event_size=65536,
        **ssl_kwargs
    )

    server = _PortusServer(uvicorn_config)

    async def _serve():
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(_custom_asyncio_exception_handler)
        if use_https:
            uvicorn_config.load()
            if uvicorn_config.ssl is not None:
                _configure_pqc_ssl_context(uvicorn_config.ssl)
        await server.serve()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        print("\nShut down completed.")
        print("-" * 60 + "\n")
    except Exception as e:
        print(f"An error occurred: {e}")
    finally:
        close_firewall_port()