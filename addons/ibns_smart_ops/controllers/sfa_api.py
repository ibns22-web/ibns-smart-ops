# -*- coding: utf-8 -*-
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import threading
import time
from collections import OrderedDict

try:
    from markupsafe import Markup, escape
except ImportError:
    from odoo.tools import Markup, html_escape as escape

import psycopg2
from odoo import http, fields
from odoo.http import request, Response
from odoo.exceptions import AccessDenied, AccessError, UserError, ValidationError
from odoo.tools import config as odoo_config

_logger = logging.getLogger(__name__)

# -------------------------------------------------------------------------
# RATE GUARD (Sliding Window In-Memory Rate Limiter + LRU Bounded Cache)
# -------------------------------------------------------------------------
# Catatan Deployment Produksi Multi-Worker (workers > 1 di odoo.conf):
# Penyimpanan in-memory bekerja per proses worker Python. Untuk pembatasan
# kuota global lintas worker di produksi, kombinasikan dengan Nginx rate limit:
#
#   http {
#       limit_req_zone $binary_remote_addr zone=sfa_api_limit:10m rate=60r/m;
#       server {
#           location /api/v1/ {
#               limit_req zone=sfa_api_limit burst=20 nodelay;
#               limit_req_status 429;
#               proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
#               proxy_set_header CF-Connecting-IP ""; # Stripped kecuali di belakang Cloudflare terverifikasi
#               proxy_pass http://127.0.0.1:8069;
#           }
#           # Blokir jalur RPC bawaan jika klien eksternal hanya memakai REST API:
#           location ~ ^/(xmlrpc|jsonrpc) { deny all; return 403; }
#       }
#   }
RATE_LIMIT_WINDOW = 60  # Jendela waktu dalam detik
RATE_LIMIT_MAX_REQUESTS = 60  # Maksimum request per jendela waktu
RATE_LIMIT_CLEANUP_INTERVAL = 60  # Interval pembersihan global dalam detik
MAX_TRACKED_IPS = 10000  # Batas maksimum IP terlacak di memori (LRU eviction)
_rate_limit_records = OrderedDict()
_rate_limit_lock = threading.Lock()
_rate_limit_last_cleanup = 0.0

# Batas ukuran payload, panjang string, dan daftar item untuk mencegah DoS memori
MAX_PAYLOAD_BYTES = 1024 * 1024  # 1 MiB
MAX_VENDOR_BILL_ITEMS = 500
MAX_NOTES_LENGTH = 2000
MAX_REASON_LENGTH = 2000
MAX_DESCRIPTION_LENGTH = 500
MAX_VENDOR_NAME_LENGTH = 255
MAX_INVOICE_NUMBER_LENGTH = 128
MAX_IDEMPOTENCY_KEY_LENGTH = 128
MIN_STATIC_FALLBACK_KEY_LENGTH = 32
MAX_MONETARY_AMOUNT = 1e12  # Batas aman presisi IEEE-754 float akuntansi Odoo (mencegah rounding drift & OverflowError)
MAX_LINE_QUANTITY = 1e9

DEFAULT_TRUSTED_PROXY_CIDRS = (
    '127.0.0.0/8',
    '::1/128',
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    'fc00::/7',
)

_KNOWN_PLACEHOLDER_KEYS = frozenset({
    'change_this_to_a_random_64_character_hex_token',
    'change_this_to_a_strong_secret_key',
    'your_sfa_api_key',
    'your-odoo-api-key',
    'replace_with_secure_random_token',
    'changeme',
    'placeholder',
    'secret',
})


def _parse_ip_address(raw_ip):
    """Memvalidasi string IP menggunakan modul ipaddress dan mengembalikan objek IP atau None."""
    if not isinstance(raw_ip, str):
        return None
    candidate = raw_ip.strip()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _parse_trusted_networks(raw_cidrs):
    """Mengonversi daftar atau string CIDR dipisah koma menjadi tuple objek ip_network yang valid."""
    if not raw_cidrs:
        return ()
    entries = raw_cidrs.split(',') if isinstance(raw_cidrs, str) else raw_cidrs
    networks = []
    for entry in entries:
        if not isinstance(entry, str):
            continue
        cleaned = entry.strip()
        if not cleaned:
            continue
        try:
            networks.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            _logger.warning("Ignoring invalid trusted proxy CIDR entry: %s", cleaned)
    return tuple(networks)


def _is_ip_in_networks(ip_obj, networks):
    """Mengembalikan True apabila ip_obj termasuk dalam salah satu network CIDR terpercaya."""
    if ip_obj is None or not networks:
        return False
    return any(ip_obj in net for net in networks)


def _is_valid_static_fallback_key(candidate):
    """Memvalidasi bahwa static fallback key memenuhi panjang minimum (>= 32) dan bukan nilai placeholder."""
    if not isinstance(candidate, str):
        return False
    if candidate != candidate.strip() or len(candidate) < MIN_STATIC_FALLBACK_KEY_LENGTH:
        return False
    lowered = candidate.lower()
    if lowered in _KNOWN_PLACEHOLDER_KEYS:
        return False
    if lowered.startswith(('change_this', 'changeme', 'replace_this', 'replace_with', '<your_', 'your_')):
        return False
    if '<' in candidate and '>' in candidate:
        return False
    if len(set(candidate)) < 8:
        return False
    return True


_DEFAULT_TRUSTED_PROXY_NETWORKS = _parse_trusted_networks(DEFAULT_TRUSTED_PROXY_CIDRS)


def _calculate_haversine_distance(lat1, lon1, lat2, lon2):
    """Menghitung jarak dalam satuan meter antara dua koordinat GPS menggunakan formula Haversine."""
    R = 6371000.0  # Radius bumi dalam meter
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    delta_phi = math.radians(lat2 - lat1)
    delta_lambda = math.radians(lon2 - lon1)

    a = (math.sin(delta_phi / 2.0) ** 2.0 +
         math.cos(phi1) * math.cos(phi2) *
         math.sin(delta_lambda / 2.0) ** 2.0)
    a = min(1.0, max(0.0, a))
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
    return round(R * c, 1)


class SfaApiController(http.Controller):

    def _json_response(self, data, status=200, rate_headers=None, headers=None):
        """Membangun objek HTTP Response JSON terstandar dengan header opsional."""
        resp_headers = dict(headers) if headers else {}
        response = Response(
            json.dumps(data),
            content_type="application/json;charset=utf-8",
            status=status,
            headers=resp_headers or None,
        )
        return self._with_rate_limit_headers(response, rate_headers)

    def _get_param_safe(self, param_key, default=None):
        """Membaca ir.config_parameter secara aman tanpa gagal saat request belum terikat ke DB."""
        try:
            if getattr(request, 'db', None) and 'ir.config_parameter' in request.env:
                val = request.env['ir.config_parameter'].sudo().get_param(param_key)
                if val is not None and val is not False:
                    return val
        except Exception:
            pass
        return default

    def _is_truthy_param(self, val):
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            return val.strip().lower() in ('true', '1', 'yes', 'on')
        return False

    def _get_trusted_proxy_networks(self):
        raw_cidrs = self._get_param_safe('ibns_smart_ops.trusted_proxy_cidrs') or os.environ.get('TRUSTED_PROXY_CIDRS')
        if isinstance(raw_cidrs, str) and raw_cidrs.strip():
            return _parse_trusted_networks(raw_cidrs)
        return _DEFAULT_TRUSTED_PROXY_NETWORKS

    def _get_trusted_cf_networks(self):
        raw_cidrs = self._get_param_safe('ibns_smart_ops.trusted_cf_proxy_cidrs') or os.environ.get('TRUSTED_CF_PROXY_CIDRS')
        if isinstance(raw_cidrs, str) and raw_cidrs.strip():
            return _parse_trusted_networks(raw_cidrs)
        return ()

    def _get_client_ip(self):
        """Menentukan IP klien secara aman dengan validasi ipaddress dan verifikasi trusted proxy.
        Header forwarding (CF-Connecting-IP dan X-Forwarded-For) hanya dipercaya apabila proxy_mode
        aktif dan alamat peer TCP asli (diambil sebelum modifikasi Werkzeug ProxyFix bila tersedia)
        berasal dari jaringan proxy terpercaya. X-Forwarded-For diproses dari kanan ke kiri
        untuk mencegah injeksi IP palsu oleh klien di sisi kiri header.
        """
        environ = request.httprequest.environ
        orig_environ = environ.get('werkzeug.proxy_fix.orig')
        raw_peer_ip = (
            orig_environ.get('REMOTE_ADDR')
            if isinstance(orig_environ, dict) and orig_environ.get('REMOTE_ADDR')
            else request.httprequest.remote_addr
        )
        peer_ip_obj = _parse_ip_address(raw_peer_ip)
        if peer_ip_obj is None:
            return 'unknown_ip'

        if not odoo_config.get('proxy_mode'):
            return str(peer_ip_obj)

        trusted_proxies = self._get_trusted_proxy_networks()
        trusted_cf_networks = self._get_trusted_cf_networks()
        peer_is_trusted_proxy = _is_ip_in_networks(peer_ip_obj, trusted_proxies)
        peer_is_trusted_cf = _is_ip_in_networks(peer_ip_obj, trusted_cf_networks)

        if not peer_is_trusted_proxy and not peer_is_trusted_cf:
            return str(peer_ip_obj)

        trust_cf_header = peer_is_trusted_cf or (
            peer_is_trusted_proxy
            and self._is_truthy_param(self._get_param_safe('ibns_smart_ops.trust_cf_connecting_ip', 'False'))
        )
        if trust_cf_header:
            cf_ip_obj = _parse_ip_address(request.httprequest.headers.get('CF-Connecting-IP'))
            if cf_ip_obj is not None:
                return str(cf_ip_obj)

        if peer_is_trusted_proxy:
            forwarded_for = environ.get('HTTP_X_FORWARDED_FOR')
            if forwarded_for:
                xff_parts = [part.strip() for part in forwarded_for.split(',') if part.strip()]
                last_trusted_obj = None
                for raw_hop in reversed(xff_parts):
                    hop_obj = _parse_ip_address(raw_hop)
                    if hop_obj is None:
                        return str(peer_ip_obj)
                    if _is_ip_in_networks(hop_obj, trusted_proxies):
                        last_trusted_obj = hop_obj
                        continue
                    return str(hop_obj)
                if last_trusted_obj is not None:
                    return str(last_trusted_obj)

        return str(peer_ip_obj)

    def _with_rate_limit_headers(self, response, rate_headers):
        """Menambahkan header informasi kuota Rate Guard ke objek Response."""
        if response is not None and rate_headers:
            for header_name, header_val in rate_headers.items():
                response.headers[header_name] = header_val
        return response

    def _check_rate_guard(self):
        """Memeriksa ambang batas frekuensi request (Rate Guard) berbasis OrderedDict LRU.
        Menjaga batas maksimum entri di memori (MAX_TRACKED_IPS) melalui LRU eviction agar
        bebas dari memory exhaustion, serta membersihkan entri kedaluwarsa secara berkala.
        Mengembalikan tuple (rate_headers, error_response).
        """
        global _rate_limit_last_cleanup
        now = time.monotonic()
        window_start = now - RATE_LIMIT_WINDOW

        client_ip = self._get_client_ip()

        with _rate_limit_lock:
            if now - _rate_limit_last_cleanup >= RATE_LIMIT_CLEANUP_INTERVAL:
                stale_identifiers = []
                for ident, record_times in list(_rate_limit_records.items()):
                    valid_times = [t for t in record_times if t > window_start]
                    if valid_times:
                        _rate_limit_records[ident] = valid_times
                    else:
                        stale_identifiers.append(ident)
                for ident in stale_identifiers:
                    _rate_limit_records.pop(ident, None)
                _rate_limit_last_cleanup = now
            elif client_ip in _rate_limit_records:
                valid_times = [t for t in _rate_limit_records[client_ip] if t > window_start]
                if valid_times:
                    _rate_limit_records[client_ip] = valid_times
                else:
                    _rate_limit_records.pop(client_ip, None)

            if client_ip in _rate_limit_records:
                _rate_limit_records.move_to_end(client_ip, last=True)
                valid_timestamps = _rate_limit_records[client_ip]
            else:
                while len(_rate_limit_records) >= MAX_TRACKED_IPS and _rate_limit_records:
                    _rate_limit_records.popitem(last=False)
                _rate_limit_records[client_ip] = []
                valid_timestamps = _rate_limit_records[client_ip]

            if len(valid_timestamps) >= RATE_LIMIT_MAX_REQUESTS:
                oldest = valid_timestamps[0]
                retry_after = max(1, int(RATE_LIMIT_WINDOW - (now - oldest)) + 1)
                _logger.warning("Rate limit exceeded for IP %s (%d requests in 60s)", client_ip, len(valid_timestamps))
                return None, self._json_response(
                    {
                        "status": "error",
                        "message": f"Too Many Requests: Rate limit of {RATE_LIMIT_MAX_REQUESTS} req/min exceeded. Retry after {retry_after}s."
                    },
                    status=429,
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(RATE_LIMIT_MAX_REQUESTS),
                        "X-RateLimit-Remaining": "0"
                    }
                )

            valid_timestamps.append(now)
            remaining = max(0, RATE_LIMIT_MAX_REQUESTS - len(valid_timestamps))
            rate_headers = {
                "X-RateLimit-Limit": str(RATE_LIMIT_MAX_REQUESTS),
                "X-RateLimit-Remaining": str(remaining),
            }
            return rate_headers, None

    def _sanitize_record(self, data):
        """Mengubah representasi nilai False internal Odoo dan koordinat kosong menjadi None (null di JSON).
        Koordinat bernilai (0.0, 0.0) (Null Island), False, atau None dikonversi menjadi null.
        Namun jika salah satu koordinat valid dan pasangannya 0.0 (misal di garis khatulistiwa lat=0.0
        atau meridian utama lon=0.0), nilai 0.0 tetap dipertahankan sebagai koordinat valid.
        Mencegah error parsing tipe data pada klien mobile akibat field kosong terkirim sebagai boolean false.
        """
        if isinstance(data, dict):
            res = {}
            has_lat = 'partner_latitude' in data
            has_lon = 'partner_longitude' in data
            is_null_island = False
            if has_lat and has_lon:
                lat_val = data.get('partner_latitude')
                lon_val = data.get('partner_longitude')
                is_null_island = (lat_val in (False, None, 0.0)) and (lon_val in (False, None, 0.0))

            for k, v in data.items():
                if k in ('partner_latitude', 'partner_longitude'):
                    if is_null_island or v is False or v is None:
                        res[k] = None
                    else:
                        res[k] = v
                elif v is False:
                    res[k] = None
                else:
                    res[k] = self._sanitize_record(v)
            return res
        elif isinstance(data, list):
            return [self._sanitize_record(v) for v in data]
        elif data is False:
            return None
        return data

    def _parse_positive_int_id(self, raw_value, field_name, required=False):
        """Memvalidasi ID record sebagai integer positif ketat (menolak bool, float, <= 0, dan digit non-ASCII).
        Mengembalikan tuple (int_id_or_None, error_response_or_None).
        """
        if raw_value is None:
            if required:
                return None, self._json_response(
                    {"status": "error", "message": f"{field_name} is required"},
                    status=400,
                )
            return None, None

        if isinstance(raw_value, bool):
            return None, self._json_response(
                {"status": "error", "message": f"Invalid {field_name} format"},
                status=400,
            )

        if isinstance(raw_value, int):
            if raw_value <= 0:
                return None, self._json_response(
                    {"status": "error", "message": f"Invalid {field_name} format"},
                    status=400,
                )
            return raw_value, None

        if isinstance(raw_value, str):
            cleaned = raw_value.strip()
            if not cleaned:
                if required:
                    return None, self._json_response(
                        {"status": "error", "message": f"{field_name} is required"},
                        status=400,
                    )
                return None, self._json_response(
                    {"status": "error", "message": f"Invalid {field_name} format"},
                    status=400,
                )
            if not (cleaned.isascii() and cleaned.isdigit()):
                return None, self._json_response(
                    {"status": "error", "message": f"Invalid {field_name} format"},
                    status=400,
                )
            parsed = int(cleaned)
            if parsed <= 0:
                return None, self._json_response(
                    {"status": "error", "message": f"Invalid {field_name} format"},
                    status=400,
                )
            return parsed, None

        return None, self._json_response(
            {"status": "error", "message": f"Invalid {field_name} format"},
            status=400,
        )

    def _parse_json_payload(self):
        """Mem-parsing body request JSON secara aman dan eksplisit dengan batas ukuran payload.
        Mengembalikan tuple (payload_dict, error_response).
        """
        content_length = request.httprequest.content_length
        if content_length is not None and content_length > MAX_PAYLOAD_BYTES:
            _logger.warning("Rejected oversized SFA API payload (Content-Length=%s)", content_length)
            return None, self._json_response(
                {"status": "error", "message": f"Payload Too Large: Request body exceeds {MAX_PAYLOAD_BYTES} bytes limit"},
                status=413,
            )

        raw_data = request.httprequest.data
        if not raw_data:
            return {}, None
        if len(raw_data) > MAX_PAYLOAD_BYTES:
            _logger.warning("Rejected oversized SFA API payload (%d bytes)", len(raw_data))
            return None, self._json_response(
                {"status": "error", "message": f"Payload Too Large: Request body exceeds {MAX_PAYLOAD_BYTES} bytes limit"},
                status=413,
            )
        try:
            body_str = raw_data.decode('utf-8')
            if not body_str.strip():
                return {}, None
            payload = json.loads(body_str)
            if not isinstance(payload, dict):
                return None, self._json_response(
                    {"status": "error", "message": "Request body must be a valid JSON object"},
                    status=400,
                )
            return payload, None
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            _logger.warning("Malformed JSON received in SFA API request: %s", str(e))
            return None, self._json_response(
                {"status": "error", "message": "Malformed JSON in request body"},
                status=400,
            )

    def _extract_idempotency_key(self, payload):
        """Mengekstrak dan memvalidasi Idempotency-Key dari header atau payload JSON.
        Mengembalikan tuple (idempotency_key_str_or_None, error_response).
        """
        raw_key = (
            request.httprequest.headers.get('X-Idempotency-Key')
            or request.httprequest.headers.get('Idempotency-Key')
            or payload.get('idempotency_key')
        )
        if raw_key is None:
            return None, None
        if isinstance(raw_key, (bool, dict, list)):
            return None, self._json_response(
                {"status": "error", "message": "Invalid idempotency_key format"},
                status=400,
            )
        cleaned = str(raw_key).strip()
        if not cleaned:
            return None, None
        if len(cleaned) > MAX_IDEMPOTENCY_KEY_LENGTH:
            return None, self._json_response(
                {"status": "error", "message": f"idempotency_key exceeds maximum length of {MAX_IDEMPOTENCY_KEY_LENGTH} characters"},
                status=400,
            )
        return cleaned, None

    def _acquire_advisory_lock(self, cr, lock_key):
        """Mengambil advisory lock PostgreSQL berbasis transaksi untuk menyerialisasi operasi konkuren."""
        digest = hashlib.blake2b(lock_key.encode('utf-8'), digest_size=8).digest()
        lock_id = int.from_bytes(digest, byteorder='big', signed=True)
        cr.execute("SELECT pg_advisory_xact_lock(%s)", (lock_id,))

    def _acquire_idempotency_lock(self, cr, idempotency_key):
        """Mengambil advisory lock PostgreSQL berbasis transaksi untuk menyerialisasi request
        konkuren dengan Idempotency-Key identik sebelum membaca/membuat account.move.
        """
        self._acquire_advisory_lock(cr, f"sfa_idem:{idempotency_key}")

    def _parse_bounded_float(self, raw_value, field_name, allow_zero=False, max_value=MAX_MONETARY_AMOUNT):
        """Memvalidasi angka finite dengan batas bawah & batas atas aman terhadap OverflowError dan precision loss."""
        bound_phrase = "greater than or equal to zero" if allow_zero else "greater than zero"
        if isinstance(raw_value, bool):
            raise ValueError(f"{field_name} must be a finite number {bound_phrase}")
        try:
            parsed = float(raw_value)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ValueError(f"Invalid {field_name} format") from exc
        if not math.isfinite(parsed) or (parsed < 0 if allow_zero else parsed <= 0):
            raise ValueError(f"{field_name} must be a finite number {bound_phrase}")
        if parsed > max_value:
            raise ValueError(f"{field_name} exceeds maximum allowed limit ({max_value:g})")
        return parsed

    def _authenticate_request(self):
        """Autentikasi request via Odoo Native API Key (scope='rpc') atau System Fallback Key opsional.
        Header Authorization wajib menggunakan skema 'Bearer <token>' (case-insensitive);
        skema lain seperti 'Basic ...' atau token mentah tanpa awalan 'Bearer ' ditolak (HTTP 401).
        Static fallback key dinonaktifkan secara default kecuali parameter
        'ibns_smart_ops.allow_static_fallback_key' bernilai True dan kunci >= 32 karakter non-placeholder.
        """
        try:
            token = (request.httprequest.headers.get('X-IBNS-KEY') or '').strip()
            if not token:
                auth_header = request.httprequest.headers.get('Authorization')
                if auth_header is not None:
                    auth_lstrip = auth_header.lstrip()
                    if auth_lstrip:
                        if auth_lstrip[:7].lower() == 'bearer ':
                            token = auth_lstrip[7:].strip()
                        else:
                            _logger.warning("SFA API request rejected: Unsupported Authorization scheme.")
                            return None, self._json_response(
                                {"status": "error", "message": "Unauthorized: Invalid Authorization scheme, expected Bearer token"},
                                status=401,
                            )

            if not token:
                _logger.warning("SFA API request rejected: Missing API key header.")
                return None, self._json_response(
                    {"status": "error", "message": "Unauthorized: Missing API key"},
                    status=401,
                )

            authenticated_user = None

            # 1. Verifikasi via Odoo Native API Keys (res.users.apikeys, scope='rpc')
            try:
                if 'res.users.apikeys' in request.env:
                    uid = request.env['res.users.apikeys'].sudo()._check_credentials(scope='rpc', key=token)
                    if uid:
                        user_candidate = request.env['res.users'].sudo().browse(uid)
                        if user_candidate.exists() and user_candidate.active:
                            authenticated_user = user_candidate
            except (AccessDenied, AccessError) as e:
                _logger.warning("Odoo native API key verification failed: %s", str(e))
                authenticated_user = None
            except Exception as e:
                _logger.warning("Error during native API credentials verification: %s", str(e))
                authenticated_user = None

            # 2. Fallback Opsional: System Integration Key (nonaktif secara default)
            if not authenticated_user and self._is_truthy_param(
                self._get_param_safe('ibns_smart_ops.allow_static_fallback_key', 'False')
            ):
                configured_key = request.env['ir.config_parameter'].sudo().get_param('ibns_smart_ops.sfa_api_key')
                env_key = os.environ.get('SFA_API_SECRET_KEY')

                # Konversi selalu ke UTF-8 bytes untuk perbandingan digest konstan-waktu
                try:
                    token_bytes = token.encode('utf-8') if isinstance(token, str) else (token or b'')
                except (UnicodeEncodeError, UnicodeDecodeError):
                    _logger.warning("Token decoding/encoding error in authentication header.")
                    return None, self._json_response(
                        {"status": "error", "message": "Unauthorized: Invalid API key format"},
                        status=401,
                    )

                is_valid_sys_key = False
                for candidate_key in (configured_key, env_key):
                    if _is_valid_static_fallback_key(candidate_key):
                        try:
                            if hmac.compare_digest(token_bytes, candidate_key.encode('utf-8')):
                                is_valid_sys_key = True
                        except Exception as e:
                            _logger.warning("Error comparing static fallback key digest: %s", str(e))

                if is_valid_sys_key:
                    user_id_param = request.env['ir.config_parameter'].sudo().get_param('ibns_smart_ops.sfa_api_user_id')
                    configured_uid_str = str(user_id_param).strip() if user_id_param not in (None, False) else ''
                    if configured_uid_str:
                        if configured_uid_str.isascii() and configured_uid_str.isdigit():
                            sys_user = request.env['res.users'].sudo().browse(int(configured_uid_str))
                            if sys_user.exists() and sys_user.active:
                                authenticated_user = sys_user
                    else:
                        service_user = request.env(su=True).ref('ibns_smart_ops.user_sfa_api_service', raise_if_not_found=False)
                        if service_user and service_user.exists() and service_user.active:
                            authenticated_user = service_user

                    if not authenticated_user:
                        _logger.warning("SFA API request rejected: Valid key but service user not found or inactive.")
                        return None, self._json_response(
                            {"status": "error", "message": "Unauthorized: Invalid or inactive API key"},
                            status=401,
                        )

            if not authenticated_user or not authenticated_user.exists() or not authenticated_user.active:
                _logger.warning("SFA API request rejected: Invalid or inactive API key.")
                return None, self._json_response(
                    {"status": "error", "message": "Unauthorized: Invalid or inactive API key"},
                    status=401,
                )

            user_sudo = authenticated_user.sudo()
            if not (user_sudo.has_group('ibns_smart_ops.group_sfa_user') or user_sudo.has_group('base.group_system')):
                _logger.warning("SFA API request rejected: User %s lacks required SFA group authorization.", authenticated_user.login)
                return None, self._json_response(
                    {"status": "error", "message": "Forbidden: User does not have SFA API access"},
                    status=403,
                )

            return authenticated_user, None
        except Exception as e:
            _logger.warning("Unexpected error during authentication: %s", str(e))
            return None, self._json_response(
                {"status": "error", "message": "Unauthorized: Authentication error"},
                status=401,
            )

    def _get_user_env(self, user, target_company=None):
        """Membangun environment Odoo untuk user terautentikasi dengan konteks multi-company yang valid.
        Memastikan 'allowed_company_ids' selalu terisi dari user.company_ids agar tidak terblokir
        oleh Record Rules multi-company, dan menempatkan target_company di urutan pertama sebagai active company.
        Mendukung juga preferensi company via header 'X-Company-Id' dan menandai explicit_company=True
        apabila header tersebut dikirim oleh klien.
        Mengembalikan tuple (user_env, explicit_company, error_response).
        """
        user_companies = user.company_ids
        if not user_companies:
            user_companies = user.company_id

        raw_cid = request.httprequest.headers.get('X-Company-Id')
        has_cid_header = (
            raw_cid is not None
            or 'X-Company-Id' in request.httprequest.headers
            or 'x-company-id' in request.httprequest.headers
        )
        explicit_company = bool(has_cid_header)

        if explicit_company:
            if isinstance(raw_cid, (bool, float)) or raw_cid is None:
                return None, explicit_company, Response(
                    json.dumps({"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            cid_str = str(raw_cid).strip()
            if not cid_str:
                return None, explicit_company, Response(
                    json.dumps({"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            try:
                if not (cid_str.isascii() and cid_str.isdigit()):
                    return None, explicit_company, Response(
                        json.dumps({"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}),
                        content_type="application/json;charset=utf-8",
                        status=400
                    )
                cid = int(cid_str)
                if cid <= 0:
                    return None, explicit_company, Response(
                        json.dumps({"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}),
                        content_type="application/json;charset=utf-8",
                        status=400
                    )
            except (ValueError, TypeError):
                return None, explicit_company, Response(
                    json.dumps({"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )

            if cid not in user_companies.ids:
                return None, explicit_company, Response(
                    json.dumps({"status": "error", "message": "Forbidden: You do not have access to the requested company"}),
                    content_type="application/json;charset=utf-8",
                    status=403
                )

            active_company = user_companies.filtered(lambda c: c.id == cid)[0]
        elif target_company:
            active_company = target_company if target_company in user_companies else (user.company_id if user.company_id in user_companies else user_companies[0])
        else:
            active_company = user.company_id if user.company_id in user_companies else user_companies[0]

        allowed_ids = [active_company.id] + [cid for cid in user_companies.ids if cid != active_company.id]
        ctx = dict(request.env.context, allowed_company_ids=allowed_ids)
        return request.env(user=user, context=ctx), explicit_company, None

    def _resolve_record_company(self, user, user_env, explicit_company, record, record_label):
        """Memvalidasi batas perusahaan pada record (partner atau sale.order) terhadap user_env.
        Jika header X-Company-Id dikirim eksplisit (explicit_company=True) dan record milik perusahaan
        berbeda, menolak dengan HTTP 400 (company mismatch) alih-alih mengalihkan target_company diam-diam.
        Auto-resolve hanya dijalankan ketika explicit_company=False.
        Mengembalikan tuple (resolved_env, error_response).
        """
        rec_company = record.company_id
        if not rec_company:
            return user_env, None

        if rec_company not in user.company_ids:
            return None, Response(
                json.dumps({"status": "error", "message": f"Forbidden: You do not have access to the {record_label}'s company"}),
                content_type="application/json;charset=utf-8",
                status=403
            )

        if rec_company != user_env.company:
            if explicit_company:
                return None, Response(
                    json.dumps({
                        "status": "error",
                        "message": f"Company mismatch: {record_label.capitalize()} belongs to a different company than the requested X-Company-Id"
                    }),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            resolved_env, _, env_error = self._get_user_env(user, target_company=rec_company)
            if env_error:
                return None, env_error
            return resolved_env, None

        return user_env, None

    def _is_idempotent_payload_matching(self, existing_move, partner, target_company, sale_order=None, amount=None):
        """Memvalidasi kesesuaian tipe dokumen dan parameter payload request dengan faktur
        (account.move) yang sudah ada untuk mencegah replay lintas tipe dokumen atau parameter berbeda (HTTP 409).
        """
        if existing_move.move_type != 'out_invoice':
            return False

        if existing_move.company_id.id != target_company.id:
            return False

        if sale_order is not None:
            return bool(
                existing_move.id in sale_order.invoice_ids.ids and
                existing_move.partner_id.commercial_partner_id.id == partner.commercial_partner_id.id
            )
        else:
            if amount is None:
                return False
            return bool(
                existing_move.partner_id.id == partner.id and
                not existing_move.invoice_origin and
                existing_move.currency_id.compare_amounts(existing_move.amount_total, amount) == 0
            )

    @http.route('/api/v1/sfa/outlets', type='http', auth='public', methods=['GET'], csrf=False, save_session=False)
    def get_outlets(self, **kwargs):
        """Mengambil daftar outlet/pelanggan lengkap beserta koordinat GPS dengan dukungan pagination.
        Dijalankan dalam security context user terautentikasi (menerapkan ACL dan ir.rule).
        Field bernilai kosong dan koordinat 0.0 disanitasi menjadi null alih-alih boolean false atau 0.0.
        Mendukung query parameter 'limit', 'offset', dan 'page'.
        Stateless: save_session=False mencegah pembuatan session cookie.
        Dilindungi Rate Guard (ambang batas request).
        """
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error
        return self._with_rate_limit_headers(self._handle_get_outlets(**kwargs), rate_headers)

    def _handle_get_outlets(self, **kwargs):
        user, auth_error = self._authenticate_request()
        if auth_error:
            return auth_error

        user_env, _, env_error = self._get_user_env(user)
        if env_error:
            return env_error

        # Parsing parameter pagination
        try:
            limit = int(kwargs.get('limit', 50))
            if limit <= 0:
                limit = 50
            limit = min(limit, 200)
        except (ValueError, TypeError):
            limit = 50

        try:
            offset = int(kwargs.get('offset', 0))
            if offset < 0:
                offset = 0
        except (ValueError, TypeError):
            offset = 0

        page_param = kwargs.get('page')
        if page_param is not None:
            try:
                page = int(page_param)
                if page > 0:
                    offset = (page - 1) * limit
            except (ValueError, TypeError):
                pass

        try:
            domain = [
                ('customer_rank', '>', 0),
                ('company_id', 'in', [False, user_env.company.id]),
            ]
            if kwargs.get('outlet_zone'):
                domain.append(('outlet_zone', '=', kwargs.get('outlet_zone')))

            total_count = user_env['res.partner'].search_count(domain)
            if offset >= total_count:
                outlets_raw = []
            else:
                outlets_raw = user_env['res.partner'].search_read(
                    domain,
                    ['id', 'name', 'street', 'city', 'partner_latitude', 'partner_longitude', 'outlet_zone', 'geofence_radius_meters'],
                    limit=limit,
                    offset=offset,
                    order='id asc'
                )
            outlets_sanitized = self._sanitize_record(outlets_raw)

            data = {
                'status': 'success',
                'authenticated_user': user.name,
                'total': total_count,
                'count': len(outlets_sanitized),
                'limit': limit,
                'offset': offset,
                'page': (offset // limit) + 1 if limit > 0 else 1,
                'outlets': outlets_sanitized
            }
            return Response(
                json.dumps(data),
                content_type='application/json;charset=utf-8',
                status=200
            )
        except AccessError as ae:
            _logger.warning("AccessError in get_outlets for user %s: %s", user.login, str(ae))
            return Response(
                json.dumps({'status': 'error', 'message': 'Forbidden: Insufficient permissions to access outlets'}),
                content_type='application/json;charset=utf-8',
                status=403
            )
        except Exception as e:
            _logger.exception("Unexpected error in get_outlets: %s", str(e))
            return Response(
                json.dumps({'status': 'error', 'message': 'Internal server error'}),
                content_type='application/json;charset=utf-8',
                status=500
            )

    @http.route('/api/v1/sfa/sync-visit', type='http', auth='public', methods=['POST'], csrf=False, save_session=False)
    def sync_visit_data(self, **post):
        """Menerima data check-in kunjungan lapangan sales/driver.
        Mencatat pesan ke chatter partner sebagai Markup HTML yang valid.
        Dilengkapi validasi Geofencing: Menghitung jarak GPS check-in dengan koordinat outlet terdaftar.
        """
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error
        return self._with_rate_limit_headers(self._handle_sync_visit_data(**post), rate_headers)

    def _handle_sync_visit_data(self, **post):
        user, auth_error = self._authenticate_request()
        if auth_error:
            return auth_error

        payload, json_error = self._parse_json_payload()
        if json_error:
            return json_error

        outlet_id, outlet_err = self._parse_positive_int_id(payload.get('outlet_id'), 'outlet_id', required=True)
        if outlet_err:
            return outlet_err

        user_env, explicit_company, env_error = self._get_user_env(user)
        if env_error:
            return env_error

        try:
            partner = user_env['res.partner'].browse(outlet_id)
            if not partner.exists() or not partner.active:
                return Response(
                    json.dumps({"status": "error", "message": "Outlet not found or archived"}),
                    content_type="application/json;charset=utf-8",
                    status=404
                )
            user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, partner, "outlet")
            if company_error:
                return company_error
            partner = partner.with_env(user_env)
            if partner.customer_rank <= 0:
                return self._json_response(
                    {"status": "error", "message": "Forbidden or invalid outlet: target partner is not a customer"},
                    status=400,
                )
        except AccessError as ae:
            _logger.warning("AccessError browsing partner %s by user %s: %s", outlet_id, user.login, str(ae))
            return Response(
                json.dumps({"status": "error", "message": "Forbidden: Insufficient permissions to access outlet"}),
                content_type="application/json;charset=utf-8",
                status=403
            )

        # ---------------------------------------------------------------------
        # GEOFENCING VALIDATION
        # ---------------------------------------------------------------------
        raw_lat = payload.get('checkin_latitude', payload.get('latitude'))
        raw_lon = payload.get('checkin_longitude', payload.get('longitude'))
        geofence_info = None
        geofence_badge = ""

        # Jika salah satu koordinat dikirimkan, keduanya wajib ada dan berupa angka finite yang valid
        if raw_lat is not None or raw_lon is not None:
            if raw_lat is None or raw_lon is None:
                return Response(
                    json.dumps({"status": "error", "message": "Both checkin_latitude and checkin_longitude are required when submitting coordinates"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            if isinstance(raw_lat, bool) or isinstance(raw_lon, bool):
                return Response(
                    json.dumps({"status": "error", "message": "Invalid checkin coordinates format: boolean values not allowed"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            try:
                checkin_lat = float(raw_lat)
                checkin_lon = float(raw_lon)
                if not (math.isfinite(checkin_lat) and math.isfinite(checkin_lon)):
                    raise ValueError("Non-finite coordinates")
                if not (-90.0 <= checkin_lat <= 90.0 and -180.0 <= checkin_lon <= 180.0):
                    raise ValueError("Coordinates out of WGS84 range")
            except (ValueError, TypeError):
                return Response(
                    json.dumps({"status": "error", "message": "Invalid checkin coordinates format: must be valid finite numbers (lat: -90..90, lon: -180..180)"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )

            has_partner_coords = (
                partner.partner_latitude is not False and partner.partner_latitude is not None and
                partner.partner_longitude is not False and partner.partner_longitude is not None
            )
            if has_partner_coords and (partner.partner_latitude != 0.0 or partner.partner_longitude != 0.0):
                dist_m = _calculate_haversine_distance(
                    checkin_lat, checkin_lon,
                    partner.partner_latitude, partner.partner_longitude
                )
                max_radius = partner.geofence_radius_meters or 200.0
                is_inside = (dist_m <= max_radius)
                geofence_info = {
                    "verified": is_inside,
                    "distance_meters": dist_m,
                    "allowed_radius_meters": max_radius,
                    "checkin_coordinates": [checkin_lat, checkin_lon]
                }
                if is_inside:
                    geofence_badge = f"<br/><span style='color: #28a745; font-weight: bold;'>&#10004; Geofence Verified ({dist_m}m dari outlet)</span>"
                else:
                    geofence_badge = f"<br/><span style='color: #dc3545; font-weight: bold;'>&#9888; Geofence Mismatch: {dist_m}m dari outlet (Radius maks: {max_radius}m)</span>"
            else:
                geofence_info = {
                    "verified": False,
                    "reason": "Outlet does not have registered GPS coordinates"
                }

        raw_notes = payload.get('notes')
        if raw_notes is not None and not isinstance(raw_notes, str):
            return self._json_response({"status": "error", "message": "notes must be a string"}, status=400)
        if isinstance(raw_notes, str) and len(raw_notes) > MAX_NOTES_LENGTH:
            return self._json_response(
                {"status": "error", "message": f"notes exceeds maximum length of {MAX_NOTES_LENGTH} characters"},
                status=400,
            )
        notes = raw_notes or ''
        clean_notes = escape(notes) if notes else ""
        formatted_notes = clean_notes.replace('\n', Markup('<br/>'))
        body_html = Markup("<b>[SFA Field Check-In]</b>") + Markup(geofence_badge) + Markup("<br/>") + formatted_notes

        # Fallback email_from dan author_id untuk kompatibilitas Odoo 18 chatter
        email_from = user.email_formatted or user.email or f'"{user.name}" <noreply@ibns.local>'
        author_id = user.partner_id.id if user.partner_id else False

        try:
            partner.message_post(
                body=body_html,
                message_type='comment',
                subtype_xmlid='mail.mt_note',
                email_from=email_from,
                author_id=author_id,
            )
            _logger.info("Field visit logged for outlet %s by user %s", partner.id, user.login)

            res_payload = {
                "status": "success",
                "message": "Visit logged to chatter",
                "outlet_id": partner.id,
                "logged_by": user.name
            }
            if geofence_info:
                res_payload["geofence"] = geofence_info

            return Response(
                json.dumps(res_payload),
                content_type="application/json;charset=utf-8",
                status=200
            )
        except AccessError as ae:
            user_env.cr.rollback()
            _logger.warning("AccessError posting chatter note by user %s: %s", user.login, str(ae))
            return Response(
                json.dumps({"status": "error", "message": "Forbidden: Insufficient permissions to log field visit"}),
                content_type="application/json;charset=utf-8",
                status=403
            )
        except (UserError, ValidationError) as ue:
            user_env.cr.rollback()
            _logger.warning("Validation error logging visit by user %s: %s", user.login, str(ue))
            return self._json_response({"status": "error", "message": str(ue)}, status=400)
        except Exception as e:
            user_env.cr.rollback()
            _logger.exception("Unexpected error logging visit to chatter: %s", str(e))
            return Response(
                json.dumps({"status": "error", "message": "Internal server error"}),
                content_type="application/json;charset=utf-8",
                status=500
            )

    @http.route('/api/v1/sfa/invoices', type='http', auth='public', methods=['POST'], csrf=False, save_session=False)
    def create_invoice(self, **post):
        """Membuat dan memposting faktur penjualan (account.move) secara atomik.
        Dilindungi Rate Guard dan Idempotency Guard.
        """
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error
        return self._with_rate_limit_headers(self._handle_create_invoice(**post), rate_headers)

    def _lookup_invoice_idempotency_replay(self, user, user_env, idempotency_key, partner, target_company, sale_order=None, amount=None):
        """Mencari faktur yang sudah ada untuk idempotency_key dan memvalidasi kecocokan parameter.
        Mengembalikan Response (200 replay, 409 mismatch, atau 403 AccessError) jika ditemukan/terblokir,
        atau None apabila belum ada record faktur dengan key tersebut.
        """
        try:
            existing_move = user_env['account.move'].search([
                ('sfa_idempotency_key', '=', idempotency_key),
            ], limit=1)
        except AccessError as ae:
            _logger.warning("AccessError during idempotency check by user %s: %s", user.login, str(ae))
            return self._json_response(
                {"status": "error", "message": "Forbidden: Insufficient permissions to access invoices"},
                status=403,
            )

        if not existing_move:
            return None

        if existing_move.move_type != 'out_invoice':
            return self._json_response(
                {"status": "error", "message": "Idempotency key already used for another document type"},
                status=409,
            )

        if not self._is_idempotent_payload_matching(existing_move, partner, target_company, sale_order=sale_order, amount=amount):
            return self._json_response(
                {"status": "error", "message": "Idempotency key already used with different request parameters"},
                status=409,
            )

        _logger.info("Idempotent replay resolved for key '%s'. Returning existing invoice %s",
                     idempotency_key, existing_move.name)
        return self._json_response(
            {
                "status": "success",
                "invoice_id": existing_move.id,
                "invoice_name": existing_move.name,
                "amount_total": existing_move.amount_total,
                "state": existing_move.state,
                "created_by": existing_move.create_uid.name or user.name,
                "idempotent_replay": True,
            },
            status=200,
        )

    def _handle_create_invoice(self, **post):
        user, auth_error = self._authenticate_request()
        if auth_error:
            return auth_error

        payload, json_error = self._parse_json_payload()
        if json_error:
            return json_error

        partner_id, partner_err = self._parse_positive_int_id(payload.get('partner_id'), 'partner_id', required=True)
        if partner_err:
            return partner_err

        sale_order_id, so_err = self._parse_positive_int_id(payload.get('sale_order_id'), 'sale_order_id', required=False)
        if so_err:
            return so_err

        raw_amount = payload.get('amount')
        amount = None
        if sale_order_id is None and raw_amount is None:
            return self._json_response({"status": "error", "message": "amount is required"}, status=400)
        if raw_amount is not None:
            # Validasi ketat finite number & batas atas: Tolak bool, NaN, Infinity, <= 0, serta nilai ekstrem (> MAX_MONETARY_AMOUNT)
            try:
                amount = self._parse_bounded_float(raw_amount, 'amount', allow_zero=False, max_value=MAX_MONETARY_AMOUNT)
            except ValueError as err:
                _logger.warning("Rejected invalid invoice amount (%s): %s", raw_amount, str(err))
                return self._json_response({"status": "error", "message": str(err)}, status=400)

        raw_description = payload.get('description')
        if raw_description is not None and not isinstance(raw_description, str):
            return self._json_response({"status": "error", "message": "description must be a string"}, status=400)
        if isinstance(raw_description, str) and len(raw_description) > MAX_DESCRIPTION_LENGTH:
            return self._json_response(
                {"status": "error", "message": f"description exceeds maximum length of {MAX_DESCRIPTION_LENGTH} characters"},
                status=400,
            )
        description = (raw_description or '').strip() or "SFA Field Invoice"

        # Ekstraksi & validasi Idempotency Key
        idempotency_key, idem_error = self._extract_idempotency_key(payload)
        if idem_error:
            return idem_error

        user_env, explicit_company, env_error = self._get_user_env(user)
        if env_error:
            return env_error

        try:
            partner = user_env['res.partner'].browse(partner_id)
            if not partner.exists() or not partner.active:
                return self._json_response({"status": "error", "message": "Active partner not found"}, status=400)
            user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, partner, "partner")
            if company_error:
                return company_error
            partner = partner.with_env(user_env)
        except AccessError as ae:
            _logger.warning("AccessError browsing partner %s by user %s: %s", partner_id, user.login, str(ae))
            return self._json_response(
                {"status": "error", "message": "Forbidden: Insufficient permissions to access partner"},
                status=403,
            )

        target_company = user_env.company

        sale_order = None
        if sale_order_id is not None:
            try:
                sale_order = user_env['sale.order'].browse(sale_order_id)
                if not sale_order.exists():
                    return self._json_response({"status": "error", "message": "Sale order not found"}, status=400)
                if sale_order.company_id not in user.company_ids:
                    return self._json_response(
                        {"status": "error", "message": "Forbidden: You do not have access to the sale order's company"},
                        status=403,
                    )
                if sale_order.partner_id.id != partner.id:
                    return self._json_response(
                        {"status": "error", "message": "Sale order does not belong to the specified partner"},
                        status=400,
                    )
                if not explicit_company and partner.company_id and sale_order.company_id and partner.company_id != sale_order.company_id:
                    return self._json_response(
                        {"status": "error", "message": "Company mismatch: Sale order company does not match partner company"},
                        status=400,
                    )
                user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, sale_order, "sale order")
                if company_error:
                    return company_error
                target_company = user_env.company
                partner = partner.with_env(user_env)
                sale_order = sale_order.with_env(user_env)
            except AccessError as ae:
                _logger.warning("AccessError browsing sale.order %s by user %s: %s", sale_order_id, user.login, str(ae))
                return self._json_response(
                    {"status": "error", "message": "Forbidden: Insufficient permissions to access sale order"},
                    status=403,
                )

        # Idempotency Check + Advisory Lock untuk mencegah race condition antar request paralel
        if idempotency_key:
            self._acquire_idempotency_lock(user_env.cr, idempotency_key)
            user_env.invalidate_all()
            replay_resp = self._lookup_invoice_idempotency_replay(
                user, user_env, idempotency_key, partner, target_company, sale_order=sale_order, amount=amount
            )
            if replay_resp is not None:
                return replay_resp

        try:
            if sale_order:
                # Kunci baris sale.order selama transaksi agar invoice paralel tidak saling balapan
                user_env.cr.execute("SELECT id FROM sale_order WHERE id = %s FOR UPDATE", (sale_order.id,))
                user_env.invalidate_all()
                if idempotency_key:
                    replay_resp = self._lookup_invoice_idempotency_replay(
                        user, user_env, idempotency_key, partner, target_company, sale_order=sale_order, amount=amount
                    )
                    if replay_resp is not None:
                        return replay_resp

                invoices = sale_order._create_invoices()
                if not invoices:
                    if idempotency_key:
                        replay_resp = self._lookup_invoice_idempotency_replay(
                            user, user_env, idempotency_key, partner, target_company, sale_order=sale_order, amount=amount
                        )
                        if replay_resp is not None:
                            return replay_resp
                    return self._json_response(
                        {"status": "error", "message": "No invoiceable lines found for this sale order"},
                        status=400,
                    )
                if len(invoices) > 1:
                    user_env.cr.rollback()
                    return self._json_response(
                        {
                            "status": "error",
                            "message": "Sale order generated multiple invoices; single-invoice SFA endpoint cannot process split invoices"
                        },
                        status=400,
                    )
                move = invoices[0]
                if move.move_type != 'out_invoice':
                    user_env.cr.rollback()
                    return self._json_response(
                        {
                            "status": "error",
                            "message": "Credit note / refund sale orders are not supported by the SFA invoice endpoint"
                        },
                        status=400,
                    )
                if idempotency_key:
                    move.sfa_idempotency_key = idempotency_key
                move.action_post()
            else:
                journal = user_env['account.journal'].search([
                    ('type', '=', 'sale'),
                    ('company_id', '=', target_company.id)
                ], limit=1)
                if not journal:
                    return self._json_response(
                        {"status": "error", "message": f"Sale journal for company '{target_company.name}' not found"},
                        status=400,
                    )

                # Gunakan default_account_id dari jurnal penjualan yang dipilih (mencegah AccessError pada
                # account.account dan mencegah pemilihan akun pendapatan acak seperti income_other/selisih kurs)
                inv_line_vals = {
                    'name': description,
                    'quantity': 1.0,
                    'price_unit': amount,
                    'tax_ids': [(5, 0, 0)],
                }
                if journal.default_account_id:
                    inv_line_vals['account_id'] = journal.default_account_id.id

                move_vals = {
                    'move_type': 'out_invoice',
                    'partner_id': partner.id,
                    'company_id': target_company.id,
                    'journal_id': journal.id,
                    'invoice_date': fields.Date.context_today(partner),
                    'invoice_line_ids': [(0, 0, inv_line_vals)],
                }
                if idempotency_key:
                    move_vals['sfa_idempotency_key'] = idempotency_key

                move = user_env['account.move'].create(move_vals)
                move.action_post()

            _logger.info("Invoice %s created and posted successfully by user %s (Amount: %s)",
                         move.name, user.login, move.amount_total)

            return self._json_response(
                {
                    "status": "success",
                    "invoice_id": move.id,
                    "invoice_name": move.name,
                    "amount_total": move.amount_total,
                    "state": move.state,
                    "created_by": user.name,
                    "idempotent_replay": False
                },
                status=201,
            )
        except AccessError as ae:
            user_env.cr.rollback()
            _logger.warning("AccessError creating/posting invoice by user %s: %s", user.login, str(ae))
            return self._json_response(
                {"status": "error", "message": "Forbidden: Insufficient permissions to create or post invoices"},
                status=403,
            )
        except (UserError, ValidationError, ValueError, OverflowError) as ue:
            user_env.cr.rollback()
            if sale_order and idempotency_key:
                user_env.invalidate_all()
                replay_resp = self._lookup_invoice_idempotency_replay(
                    user, user_env, idempotency_key, partner, target_company, sale_order=sale_order, amount=amount
                )
                if replay_resp is not None:
                    return replay_resp
            _logger.warning("Business logic error creating invoice by user %s: %s", user.login, str(ue))
            return self._json_response({"status": "error", "message": str(ue)}, status=400)
        except psycopg2.IntegrityError as ie:
            user_env.cr.rollback()
            user_env.invalidate_all()
            # Race condition handling: tangani request paralel dengan Idempotency-Key yang sama persis
            if idempotency_key:
                replay_resp = self._lookup_invoice_idempotency_replay(
                    user, user_env, idempotency_key, partner, target_company, sale_order=sale_order, amount=amount
                )
                if replay_resp is not None:
                    return replay_resp
            _logger.warning("Database integrity constraint violated during invoice creation: %s", str(ie))
            return self._json_response(
                {"status": "error", "message": "Idempotency key collision or database constraint violated"},
                status=409,
            )
        except Exception as e:
            user_env.cr.rollback()
            _logger.exception("Unexpected error creating invoice: %s", str(e))
            return self._json_response({"status": "error", "message": "Internal server error"}, status=500)
