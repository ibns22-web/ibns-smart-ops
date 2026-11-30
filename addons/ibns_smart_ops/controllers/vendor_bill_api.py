# -*- coding: utf-8 -*-
"""
Vendor Bill Draft API — ibns_smart_ops
Endpoint: POST /api/v1/vendor-bills/draft

Membuat vendor bill (account.move type=in_invoice) dalam status draft
berdasarkan payload JSON yang dikirim oleh klien eksternal.
Dilindungi autentikasi Bearer token, rate-guard, dan idempotency guard.
"""

import json
import logging
import os
import threading
import time
from collections import defaultdict

from odoo import http, fields
from odoo.http import request, Response
from odoo.exceptions import AccessDenied, AccessError, UserError, ValidationError
import hmac
import psycopg2

_logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# RATE GUARD (sliding-window, shared dengan SfaApiController)
# ---------------------------------------------------------------------------
_VB_RATE_LIMIT_WINDOW = 60          # detik
_VB_RATE_LIMIT_MAX_REQUESTS = 60    # req/menit per IP
_vb_rate_records: dict = defaultdict(list)
_vb_rate_lock = threading.Lock()


class VendorBillApiController(http.Controller):
    """Controller untuk Vendor Bill Draft REST API."""

    # -----------------------------------------------------------------------
    # Internal helpers
    # -----------------------------------------------------------------------

    def _check_rate_guard(self):
        """Sliding-window rate limiter, 60 req/menit per IP.
        Mengembalikan Response HTTP 429 jika limit terlampaui, None jika aman.
        """
        now = time.time()
        window_start = now - _VB_RATE_LIMIT_WINDOW
        client_ip = request.httprequest.remote_addr or 'unknown_ip'

        with _vb_rate_lock:
            # Bersihkan entry yang kadaluarsa
            stale = [ip for ip, times in list(_vb_rate_records.items())
                     if not [t for t in times if t > window_start]]
            for ip in stale:
                _vb_rate_records.pop(ip, None)
            for ip in list(_vb_rate_records):
                _vb_rate_records[ip] = [t for t in _vb_rate_records[ip] if t > window_start]

            timestamps = _vb_rate_records[client_ip]
            if len(timestamps) >= _VB_RATE_LIMIT_MAX_REQUESTS:
                retry_after = max(1, int(_VB_RATE_LIMIT_WINDOW - (now - timestamps[0])) + 1)
                return Response(
                    json.dumps({
                        "status": "error",
                        "message": (
                            f"Too Many Requests: Rate limit of {_VB_RATE_LIMIT_MAX_REQUESTS} "
                            f"req/min exceeded. Retry after {retry_after}s."
                        )
                    }),
                    content_type="application/json;charset=utf-8",
                    status=429,
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(_VB_RATE_LIMIT_MAX_REQUESTS),
                        "X-RateLimit-Remaining": "0",
                    }
                )
            _vb_rate_records[client_ip].append(now)
        return None

    def _authenticate_request(self):
        """Autentikasi via Odoo Native API Key atau System Integration Key.
        Mengembalikan (user_record, None) jika valid, atau (None, Response) jika tidak.
        """
        try:
            token = request.httprequest.headers.get('X-IBNS-KEY')
            if not token:
                auth_header = request.httprequest.headers.get('Authorization', '')
                if auth_header.startswith('Bearer '):
                    token = auth_header[7:].strip()
                else:
                    token = auth_header.strip()

            if not token:
                return None, Response(
                    json.dumps({"status": "error", "message": "Unauthorized: Missing API key"}),
                    content_type="application/json;charset=utf-8",
                    status=401
                )

            authenticated_user = None

            # 1. Odoo native API keys
            try:
                if 'res.users.apikeys' in request.env:
                    uid = request.env['res.users.apikeys'].sudo()._check_credentials(
                        scope='rpc', key=token
                    )
                    if uid:
                        candidate = request.env['res.users'].sudo().browse(uid)
                        if candidate.exists() and candidate.active:
                            authenticated_user = candidate
            except (AccessDenied, AccessError):
                authenticated_user = None
            except Exception as exc:
                _logger.warning("Native API key check error: %s", exc)
                authenticated_user = None

            # 2. Fallback: system integration key (ir.config_parameter / env var)
            if not authenticated_user:
                configured_key = request.env['ir.config_parameter'].sudo().get_param(
                    'ibns_smart_ops.sfa_api_key'
                )
                env_key = os.environ.get('SFA_API_SECRET_KEY')

                try:
                    token_bytes = token.encode('utf-8')
                except (UnicodeEncodeError, UnicodeDecodeError):
                    return None, Response(
                        json.dumps({"status": "error", "message": "Unauthorized: Invalid API key format"}),
                        content_type="application/json;charset=utf-8",
                        status=401
                    )

                is_valid = False
                if configured_key:
                    try:
                        is_valid = is_valid or hmac.compare_digest(
                            token_bytes, configured_key.encode('utf-8')
                        )
                    except Exception:
                        pass
                if env_key:
                    try:
                        is_valid = is_valid or hmac.compare_digest(
                            token_bytes, env_key.encode('utf-8')
                        )
                    except Exception:
                        pass

                if is_valid:
                    # Coba service user khusus
                    service_user = request.env(su=True).ref(
                        'ibns_smart_ops.user_sfa_api_service', raise_if_not_found=False
                    )
                    if service_user and service_user.exists() and service_user.active:
                        authenticated_user = service_user
                    else:
                        # Fallback: administrator
                        admin = request.env['res.users'].sudo().browse(
                            request.env.ref('base.user_admin').id
                        )
                        if admin.exists() and admin.active:
                            authenticated_user = admin

                    if not authenticated_user:
                        return None, Response(
                            json.dumps({"status": "error", "message": "Unauthorized: Invalid or inactive API key"}),
                            content_type="application/json;charset=utf-8",
                            status=401
                        )

            if not authenticated_user or not authenticated_user.active:
                return None, Response(
                    json.dumps({"status": "error", "message": "Unauthorized: Invalid or inactive API key"}),
                    content_type="application/json;charset=utf-8",
                    status=401
                )

            # Cek grup: SFA user atau system admin
            user_sudo = authenticated_user.sudo()
            has_access = (
                user_sudo.has_group('ibns_smart_ops.group_sfa_user')
                or user_sudo.has_group('base.group_system')
            )
            if not has_access:
                return None, Response(
                    json.dumps({"status": "error", "message": "Forbidden: User does not have SFA API access"}),
                    content_type="application/json;charset=utf-8",
                    status=403
                )

            return authenticated_user, None

        except Exception as exc:
            _logger.warning("Unexpected authentication error: %s", exc)
            return None, Response(
                json.dumps({"status": "error", "message": "Unauthorized: Authentication error"}),
                content_type="application/json;charset=utf-8",
                status=401
            )

    def _parse_json_payload(self):
        """Parse body JSON secara aman. Mengembalikan (dict, None) atau (None, Response)."""
        raw = request.httprequest.data
        if not raw:
            return {}, None
        try:
            body = raw.decode('utf-8')
            if not body.strip():
                return {}, None
            payload = json.loads(body)
            if not isinstance(payload, dict):
                return None, Response(
                    json.dumps({"status": "error", "message": "Request body must be a valid JSON object"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            return payload, None
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _logger.warning("Malformed JSON in vendor bill request: %s", exc)
            return None, Response(
                json.dumps({"status": "error", "message": "Malformed JSON in request body"}),
                content_type="application/json;charset=utf-8",
                status=400
            )

    def _get_user_env(self, user):
        """Membangun environment Odoo untuk user terautentikasi (multi-company safe)."""
        user_companies = user.company_ids or user.company_id
        active_company = user.company_id if user.company_id in user_companies else user_companies[0]
        allowed_ids = [active_company.id] + [
            cid for cid in user_companies.ids if cid != active_company.id
        ]
        ctx = dict(request.env.context, allowed_company_ids=allowed_ids)
        return request.env(user=user, context=ctx)

    # -----------------------------------------------------------------------
    # Route
    # -----------------------------------------------------------------------

    @http.route(
        '/api/v1/vendor-bills/draft',
        type='http',
        auth='public',
        methods=['POST'],
        csrf=False,
        save_session=False,
    )
    def create_vendor_bill_draft(self, **kwargs):
        """Membuat vendor bill (in_invoice) dalam status **draft**.

        Request Headers:
          Authorization: Bearer <token>
          Idempotency-Key: <unique-key>   (opsional)

        Request Body (JSON):
          {
            "vendor_name"    : str   -- nama vendor (wajib)
            "invoice_number" : str   -- nomor referensi (opsional)
            "items"          : [     -- baris tagihan (wajib, ≥ 1)
              {
                "description": str,
                "quantity"   : float,
                "unit_price" : float
              }
            ]
          }

        Response HTTP 201 — bill berhasil dibuat dalam status draft.
        """
        # --- Rate Guard ---
        rate_err = self._check_rate_guard()
        if rate_err:
            return rate_err

        # --- Autentikasi ---
        user, auth_err = self._authenticate_request()
        if auth_err:
            return auth_err

        # --- Parse JSON ---
        payload, json_err = self._parse_json_payload()
        if json_err:
            return json_err

        # --- Validasi field wajib ---
        vendor_name = payload.get('vendor_name', '').strip() if payload.get('vendor_name') else ''
        if not vendor_name:
            return Response(
                json.dumps({"status": "error", "message": "vendor_name is required"}),
                content_type="application/json;charset=utf-8",
                status=400
            )

        items = payload.get('items')
        if not items or not isinstance(items, list) or len(items) == 0:
            return Response(
                json.dumps({"status": "error", "message": "items must be a non-empty list"}),
                content_type="application/json;charset=utf-8",
                status=400
            )

        # Validasi setiap item
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                return Response(
                    json.dumps({"status": "error", "message": f"items[{idx}] must be an object"}),
                    content_type="application/json;charset=utf-8",
                    status=400
                )
            try:
                qty = float(item.get('quantity', 1))
                price = float(item.get('unit_price', 0))
            except (ValueError, TypeError):
                return Response(
                    json.dumps({
                        "status": "error",
                        "message": f"items[{idx}]: quantity and unit_price must be numbers"
                    }),
                    content_type="application/json;charset=utf-8",
                    status=400
                )

        # --- Idempotency Key ---
        idempotency_key = (
            request.httprequest.headers.get('X-Idempotency-Key')
            or request.httprequest.headers.get('Idempotency-Key')
            or payload.get('idempotency_key')
        )
        if idempotency_key:
            idempotency_key = str(idempotency_key).strip()

        # --- Env user ---
        user_env = self._get_user_env(user)
        target_company = user_env.company

        # --- Idempotency Check ---
        if idempotency_key:
            try:
                existing = user_env['account.move'].search(
                    [('sfa_idempotency_key', '=', idempotency_key)], limit=1
                )
                if existing:
                    _logger.info(
                        "Vendor bill idempotent replay for key '%s' → move %s",
                        idempotency_key, existing.name
                    )
                    return Response(
                        json.dumps({
                            "status": "success",
                            "bill_id": existing.id,
                            "bill_name": existing.name or False,
                            "state": existing.state,
                            "partner_name": existing.partner_id.name,
                            "amount_total": existing.amount_total,
                            "idempotent_replay": True,
                        }),
                        content_type="application/json;charset=utf-8",
                        status=200
                    )
            except AccessError:
                pass  # izinkan proses berlanjut; create akan gagal sendiri jika ada constraint

        try:
            # --- Cari atau buat vendor (res.partner) ---
            Partner = user_env['res.partner'].sudo()
            partner = Partner.search(
                [('name', '=', vendor_name), ('supplier_rank', '>', 0)], limit=1
            )
            if not partner:
                # Coba cari tanpa filter supplier_rank (mungkin belum ditandai supplier)
                partner = Partner.search([('name', '=', vendor_name)], limit=1)
            if not partner:
                # Buat partner baru
                partner = Partner.create({'name': vendor_name, 'supplier_rank': 1})
                _logger.info("Created new partner '%s' (id=%s)", vendor_name, partner.id)

            # --- Cari jurnal pembelian ---
            purchase_journal = user_env['account.journal'].search(
                [('type', '=', 'purchase'), ('company_id', '=', target_company.id)],
                limit=1
            )
            if not purchase_journal:
                return Response(
                    json.dumps({
                        "status": "error",
                        "message": f"Purchase journal for company '{target_company.name}' not found"
                    }),
                    content_type="application/json;charset=utf-8",
                    status=400
                )

            # --- Susun baris invoice ---
            invoice_line_ids = []
            for item in items:
                desc = str(item.get('description', 'Item')).strip() or 'Item'
                try:
                    qty = float(item.get('quantity', 1))
                    price = float(item.get('unit_price', 0))
                except (ValueError, TypeError):
                    qty, price = 1.0, 0.0

                line_vals = {
                    'name': desc,
                    'quantity': qty,
                    'price_unit': price,
                    'tax_ids': [(5, 0, 0)],  # hapus pajak default → tanpa pajak
                }
                # Gunakan default account dari jurnal jika tersedia
                if purchase_journal.default_account_id:
                    line_vals['account_id'] = purchase_journal.default_account_id.id

                invoice_line_ids.append((0, 0, line_vals))

            # --- Buat account.move (vendor bill, state=draft) ---
            invoice_number = payload.get('invoice_number', '')
            move_vals = {
                'move_type': 'in_invoice',
                'partner_id': partner.id,
                'company_id': target_company.id,
                'journal_id': purchase_journal.id,
                'invoice_date': fields.Date.context_today(user_env['res.partner']),
                'invoice_line_ids': invoice_line_ids,
            }
            if invoice_number:
                move_vals['ref'] = invoice_number

            if idempotency_key:
                move_vals['sfa_idempotency_key'] = idempotency_key

            bill = user_env['account.move'].sudo().create(move_vals)
            # Tetap dalam status draft — tidak memanggil action_post()

            _logger.info(
                "Vendor bill draft created: id=%s name=%s vendor=%s by user=%s",
                bill.id, bill.name, vendor_name, user.login
            )

            return Response(
                json.dumps({
                    "status": "success",
                    "bill_id": bill.id,
                    "bill_name": bill.name or False,
                    "state": bill.state,
                    "partner_name": partner.name,
                    "amount_total": bill.amount_total,
                    "idempotent_replay": False,
                }),
                content_type="application/json;charset=utf-8",
                status=201
            )

        except AccessError as ae:
            user_env.cr.rollback()
            _logger.warning("AccessError creating vendor bill by user %s: %s", user.login, ae)
            return Response(
                json.dumps({"status": "error", "message": "Forbidden: Insufficient permissions"}),
                content_type="application/json;charset=utf-8",
                status=403
            )
        except (UserError, ValidationError) as ue:
            user_env.cr.rollback()
            _logger.warning("Business logic error creating vendor bill: %s", ue)
            return Response(
                json.dumps({"status": "error", "message": str(ue)}),
                content_type="application/json;charset=utf-8",
                status=400
            )
        except psycopg2.IntegrityError as ie:
            user_env.cr.rollback()
            _logger.warning("DB integrity error creating vendor bill: %s", ie)
            if idempotency_key:
                existing = user_env['account.move'].search(
                    [('sfa_idempotency_key', '=', idempotency_key)], limit=1
                )
                if existing:
                    return Response(
                        json.dumps({
                            "status": "success",
                            "bill_id": existing.id,
                            "bill_name": existing.name or False,
                            "state": existing.state,
                            "partner_name": existing.partner_id.name,
                            "amount_total": existing.amount_total,
                            "idempotent_replay": True,
                        }),
                        content_type="application/json;charset=utf-8",
                        status=200
                    )
            return Response(
                json.dumps({"status": "error", "message": "Database constraint violation"}),
                content_type="application/json;charset=utf-8",
                status=409
            )
        except Exception as exc:
            user_env.cr.rollback()
            _logger.exception("Unexpected error creating vendor bill: %s", exc)
            return Response(
                json.dumps({"status": "error", "message": "Internal server error"}),
                content_type="application/json;charset=utf-8",
                status=500
            )
