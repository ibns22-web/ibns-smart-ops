import hashlib
import hmac
import json
import logging
import math
import re

import psycopg2

try:
    from markupsafe import Markup, escape
except ImportError:
    from odoo.tools import Markup
    from odoo.tools import html_escape as escape

from odoo import fields, http
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tools import float_compare

from .sfa_api import (
    MAX_DESCRIPTION_LENGTH,
    MAX_INVOICE_NUMBER_LENGTH,
    MAX_LINE_QUANTITY,
    MAX_MONETARY_AMOUNT,
    MAX_REASON_LENGTH,
    MAX_VENDOR_BILL_ITEMS,
    MAX_VENDOR_NAME_LENGTH,
    SfaApiController,
)

_logger = logging.getLogger(__name__)
_ISO_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')


class VendorBillApiController(SfaApiController):

    def _parse_iso_date(self, raw_value, field_name):
        """Memvalidasi string tanggal berformat ketat YYYY-MM-DD dan valid di kalender."""
        if raw_value is None:
            return ''
        if not isinstance(raw_value, str):
            raise TypeError(f"{field_name} must be a date string (YYYY-MM-DD)")
        cleaned = raw_value.strip()
        if not cleaned:
            return ''
        if len(cleaned) > 32 or not _ISO_DATE_RE.match(cleaned):
            raise ValueError(f"{field_name} must be a date string (YYYY-MM-DD)")
        fields.Date.from_string(cleaned)
        return cleaned

    def _escape_ilike_pattern(self, value):
        """Melakukan escape karakter wildcard SQL LIKE (\\, %, _) untuk pencocokan =ilike eksak."""
        return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    def _find_vendor_partner(self, user_env, vendor_name):
        """Mencari partner supplier (supplier_rank > 0) secara exact case-insensitive dalam cakupan perusahaan aktif.
        Urutan prioritas: partner milik company aktif dulu (di PostgreSQL ORDER BY company_id ASC
        menempatkan NULL/False di urutan akhir), lalu supplier_rank tertinggi, dan id terkecil sebagai pemecah seri.
        """
        escaped_name = self._escape_ilike_pattern(vendor_name)
        return user_env['res.partner'].search([
            ('name', '=ilike', escaped_name),
            ('supplier_rank', '>', 0),
            '|',
            ('company_id', '=', False),
            ('company_id', '=', user_env.company.id),
        ], order='company_id asc, supplier_rank desc, id asc', limit=1)

    def _compute_vendor_bill_request_hash(
        self,
        company_id,
        partner_id,
        invoice_number,
        invoice_lines,
        invoice_date,
        due_date,
    ):
        """Menghitung hash SHA-256 kanonik atas parameter request agar replay mismatch (termasuk penghilangan tanggal)
        dapat dideteksi tanpa false-positive terhadap nilai default Odoo.
        """
        canonical = {
            "move_type": "in_invoice",
            "company_id": company_id,
            "partner_id": partner_id,
            "invoice_number": invoice_number or "",
            "invoice_date": invoice_date or "",
            "due_date": due_date or "",
            "items": [
                [
                    req_vals['name'],
                    f"{req_vals['quantity']:.4f}",
                    f"{req_vals['price_unit']:.4f}",
                ]
                for _, _, req_vals in (invoice_lines or [])
            ],
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(',', ':')).encode('utf-8')
        return hashlib.sha256(encoded).hexdigest()

    def _is_vendor_bill_idempotent_matching(
        self,
        existing_move,
        company_id,
        partner=None,
        invoice_number=None,
        invoice_lines=None,
        invoice_date='',
        due_date='',
    ):
        """Memvalidasi kesesuaian parameter payload request dengan draft vendor bill yang sudah ada."""
        if existing_move.move_type != 'in_invoice' or existing_move.company_id.id != company_id:
            return False
        if partner is None or existing_move.partner_id.id != partner.id:
            return False
        if invoice_number is not None and (existing_move.ref or '') != invoice_number:
            return False

        req_invoice_date = invoice_date or ''
        req_due_date = due_date or ''
        if existing_move.sfa_idempotency_hash:
            expected_hash = self._compute_vendor_bill_request_hash(
                company_id=company_id,
                partner_id=partner.id,
                invoice_number=invoice_number,
                invoice_lines=invoice_lines,
                invoice_date=req_invoice_date,
                due_date=req_due_date,
            )
            if not hmac.compare_digest(existing_move.sfa_idempotency_hash, expected_hash):
                return False
        else:
            existing_inv_date = str(existing_move.invoice_date or '')
            if existing_inv_date != req_invoice_date:
                return False
            if req_due_date and str(existing_move.invoice_date_due or '') != req_due_date:
                return False

        if invoice_lines is not None:
            existing_lines = existing_move.invoice_line_ids.sorted('id')
            if len(existing_lines) != len(invoice_lines):
                return False
            for existing_line, (_, _, req_vals) in zip(existing_lines, invoice_lines):
                if (existing_line.name or '') != req_vals['name']:
                    return False
                if float_compare(existing_line.quantity, req_vals['quantity'], precision_digits=4) != 0:
                    return False
                if float_compare(existing_line.price_unit, req_vals['price_unit'], precision_digits=4) != 0:
                    return False
        return True

    def _lookup_vendor_bill_idempotency_replay(
        self,
        user_env,
        idempotency_key,
        partner=None,
        invoice_number=None,
        invoice_lines=None,
        invoice_date=None,
        due_date=None,
    ):
        """Mencari draft vendor bill yang sudah ada untuk idempotency_key dan mengembalikan (payload, status) atau None."""
        existing_move = user_env['account.move'].search([
            ('sfa_idempotency_key', '=', idempotency_key),
        ], limit=1)
        if not existing_move:
            return None
        if existing_move.move_type != 'in_invoice' or existing_move.company_id.id != user_env.company.id:
            return {"status": "error", "message": "Idempotency key already used for another document type"}, 409
        if not self._is_vendor_bill_idempotent_matching(
            existing_move,
            user_env.company.id,
            partner=partner,
            invoice_number=invoice_number,
            invoice_lines=invoice_lines,
            invoice_date=invoice_date,
            due_date=due_date,
        ):
            return {"status": "error", "message": "Idempotency key already used with different request parameters"}, 409
        return {
            "status": "success",
            "vendor_bill_id": existing_move.id,
            "bill_name": existing_move.name or '',
            "amount_total": existing_move.amount_total,
            "state": existing_move.state,
            "idempotent_replay": True,
        }, 200

    @http.route('/api/v1/vendor-bills/draft', type='http', auth='public', methods=['POST'], csrf=False, save_session=False)
    def create_draft_vendor_bill(self, **post):
        """Membuat Draft Vendor Bill (in_invoice) dari hasil ekstraksi AI Reconciler."""
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        user, auth_error = self._authenticate_request()
        if auth_error:
            return self._with_rate_limit_headers(auth_error, rate_headers)

        payload, json_error = self._parse_json_payload()
        if json_error:
            return self._with_rate_limit_headers(json_error, rate_headers)

        user_env, explicit_company, env_error = self._get_user_env(user)
        if env_error:
            return self._with_rate_limit_headers(env_error, rate_headers)

        idempotency_key, idem_error = self._extract_idempotency_key(payload)
        if idem_error:
            return self._with_rate_limit_headers(idem_error, rate_headers)

        partner = None
        invoice_number = ''
        invoice_date = ''
        due_date = ''
        invoice_lines = None

        try:
            raw_vendor_name = payload.get('vendor_name') if payload.get('vendor_name') is not None else payload.get('supplier')
            if raw_vendor_name is None:
                raw_vendor_name = ''
            if not isinstance(raw_vendor_name, str):
                raise TypeError("vendor_name must be a string")
            if len(raw_vendor_name) > MAX_VENDOR_NAME_LENGTH:
                raise ValueError(f"vendor_name exceeds maximum length of {MAX_VENDOR_NAME_LENGTH} characters")
            vendor_name = raw_vendor_name.strip()
            if not vendor_name:
                raise ValueError("vendor_name is required")

            raw_auto_create = payload.get('auto_create_vendor')
            if raw_auto_create is not None and not isinstance(raw_auto_create, bool):
                raise ValueError("auto_create_vendor must be a boolean")
            auto_create_vendor = bool(raw_auto_create)

            raw_invoice_number = payload.get('invoice_number')
            if raw_invoice_number is None:
                raw_invoice_number = ''
            if not isinstance(raw_invoice_number, str):
                raise TypeError("invoice_number must be a string")
            if len(raw_invoice_number) > MAX_INVOICE_NUMBER_LENGTH:
                raise ValueError(f"invoice_number exceeds maximum length of {MAX_INVOICE_NUMBER_LENGTH} characters")
            invoice_number = raw_invoice_number.strip()

            invoice_date = self._parse_iso_date(payload.get('invoice_date'), 'invoice_date')
            due_date = self._parse_iso_date(payload.get('due_date'), 'due_date')
            if invoice_date and due_date and fields.Date.from_string(due_date) < fields.Date.from_string(invoice_date):
                raise ValueError("due_date cannot be earlier than invoice_date")

            if 'items' in payload and payload.get('items') is not None:
                items = payload.get('items')
            elif 'lines' in payload and payload.get('lines') is not None:
                items = payload.get('lines')
            else:
                items = []
            if not isinstance(items, list) or len(items) == 0:
                raise ValueError("items must be a non-empty list")
            if len(items) > MAX_VENDOR_BILL_ITEMS:
                raise ValueError(f"items cannot exceed {MAX_VENDOR_BILL_ITEMS} lines")

            journal = user_env['account.journal'].search([
                ('type', '=', 'purchase'),
                ('company_id', '=', user_env.company.id),
            ], limit=1)
            if not journal:
                raise ValueError("Purchase journal not found")

            invoice_lines = []
            total_bill_amount = 0.0
            for item in items:
                if not isinstance(item, dict):
                    raise TypeError("Each item in items must be a JSON object")

                qty_raw = item.get('quantity') if item.get('quantity') is not None else 1.0
                quantity = self._parse_bounded_float(qty_raw, 'Item quantity', allow_zero=False, max_value=MAX_LINE_QUANTITY)

                if item.get('unit_price') is not None:
                    price_raw = item.get('unit_price')
                elif item.get('price_unit') is not None:
                    price_raw = item.get('price_unit')
                else:
                    raise ValueError("Item unit_price (or price_unit) is required")
                price_unit = self._parse_bounded_float(price_raw, 'Item unit_price', allow_zero=True, max_value=MAX_MONETARY_AMOUNT)

                try:
                    line_subtotal = quantity * price_unit
                except OverflowError as exc:
                    raise ValueError("Item subtotal overflows supported numeric range") from exc
                if not math.isfinite(line_subtotal) or line_subtotal > MAX_MONETARY_AMOUNT:
                    raise ValueError(f"Item subtotal exceeds maximum allowed limit ({MAX_MONETARY_AMOUNT:g})")
                total_bill_amount += line_subtotal
                if not math.isfinite(total_bill_amount) or total_bill_amount > MAX_MONETARY_AMOUNT:
                    raise ValueError(f"Total vendor bill amount exceeds maximum allowed limit ({MAX_MONETARY_AMOUNT:g})")

                desc_raw = item.get('description') if item.get('description') is not None else item.get('name')
                if desc_raw is None:
                    desc_raw = 'Item Supplier'
                if not isinstance(desc_raw, str):
                    raise TypeError("Item description must be a string")
                if len(desc_raw) > MAX_DESCRIPTION_LENGTH:
                    raise ValueError(f"Item description exceeds maximum length of {MAX_DESCRIPTION_LENGTH} characters")

                line_vals = {
                    'name': desc_raw.strip() or 'Item Supplier',
                    'quantity': quantity,
                    'price_unit': price_unit,
                    'tax_ids': [(5, 0, 0)],
                }
                if journal.default_account_id:
                    line_vals['account_id'] = journal.default_account_id.id
                invoice_lines.append((0, 0, line_vals))

            if idempotency_key:
                self._acquire_idempotency_lock(user_env.cr, idempotency_key)
                user_env.invalidate_all()

            partner = self._find_vendor_partner(user_env, vendor_name)
            if partner:
                user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, partner, "vendor")
                if company_error:
                    return self._with_rate_limit_headers(company_error, rate_headers)
                partner = partner.with_env(user_env)

            if idempotency_key:
                replay_res = self._lookup_vendor_bill_idempotency_replay(
                    user_env,
                    idempotency_key,
                    partner=partner if partner else None,
                    invoice_number=invoice_number,
                    invoice_lines=invoice_lines,
                    invoice_date=invoice_date,
                    due_date=due_date,
                )
                if replay_res is not None:
                    replay_payload, replay_status = replay_res
                    return self._json_response(replay_payload, status=replay_status, rate_headers=rate_headers)

            effective_invoice_date = (
                fields.Date.from_string(invoice_date)
                if invoice_date
                else fields.Date.context_today(partner or user_env['res.partner'])
            )
            if due_date and fields.Date.from_string(due_date) < effective_invoice_date:
                raise ValueError("due_date cannot be earlier than invoice_date")

            if not partner:
                if not auto_create_vendor:
                    raise ValueError("Vendor not found in active company; pass auto_create_vendor=true to create automatically")
                self._acquire_advisory_lock(user_env.cr, f"vb_vendor:{user_env.company.id}:{vendor_name.lower()}")
                user_env.invalidate_all()
                partner = self._find_vendor_partner(user_env, vendor_name)
                if partner:
                    user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, partner, "vendor")
                    if company_error:
                        return self._with_rate_limit_headers(company_error, rate_headers)
                    partner = partner.with_env(user_env)
                else:
                    partner = user_env['res.partner'].create({
                        'name': vendor_name,
                        'supplier_rank': 1,
                        'company_id': user_env.company.id,
                    })

            move_vals = {
                'move_type': 'in_invoice',
                'partner_id': partner.id,
                'ref': invoice_number or False,
                'company_id': user_env.company.id,
                'journal_id': journal.id,
                'invoice_date': invoice_date or effective_invoice_date,
                'invoice_line_ids': invoice_lines,
            }
            if due_date:
                move_vals['invoice_date_due'] = due_date
            if idempotency_key:
                move_vals['sfa_idempotency_key'] = idempotency_key
                move_vals['sfa_idempotency_hash'] = self._compute_vendor_bill_request_hash(
                    company_id=user_env.company.id,
                    partner_id=partner.id,
                    invoice_number=invoice_number,
                    invoice_lines=invoice_lines,
                    invoice_date=invoice_date,
                    due_date=due_date,
                )

            # Sengaja dibiarkan DRAFT (tanpa action_post) demi keamanan audit
            bill = user_env['account.move'].create(move_vals)

            email_from = user.email_formatted or user.email or f'"{user.name}" <noreply@ibns.local>'
            author_id = user.partner_id.id if user.partner_id else False
            bill.message_post(
                body=Markup("<b>[AI Reconciler]</b> Draft Vendor Bill dibuat otomatis. Menunggu verifikasi akhir."),
                message_type='comment',
                subtype_xmlid='mail.mt_note',
                email_from=email_from,
                author_id=author_id,
            )

            return self._json_response(
                {
                    "status": "success",
                    "vendor_bill_id": bill.id,
                    "bill_name": bill.name or '',
                    "amount_total": bill.amount_total,
                    "state": bill.state,
                    "idempotent_replay": False,
                },
                status=201,
                rate_headers=rate_headers,
            )
        except AccessError as err:
            user_env.cr.rollback()
            _logger.warning("AccessError creating draft vendor bill by user %s: %s", user.login, str(err))
            return self._json_response(
                {"status": "error", "message": "Forbidden: Insufficient permissions to create vendor bill"},
                status=403,
                rate_headers=rate_headers,
            )
        except (UserError, ValidationError, ValueError, TypeError, OverflowError) as err:
            user_env.cr.rollback()
            return self._json_response({"status": "error", "message": str(err)}, status=400, rate_headers=rate_headers)
        except psycopg2.IntegrityError:
            user_env.cr.rollback()
            user_env.invalidate_all()
            if idempotency_key:
                try:
                    resolved_partner = self._find_vendor_partner(user_env, vendor_name) if 'vendor_name' in locals() else None
                    replay_res = self._lookup_vendor_bill_idempotency_replay(
                        user_env,
                        idempotency_key,
                        partner=resolved_partner if resolved_partner else None,
                        invoice_number=invoice_number,
                        invoice_lines=invoice_lines,
                        invoice_date=invoice_date,
                        due_date=due_date,
                    )
                    if replay_res is not None:
                        replay_payload, replay_status = replay_res
                        return self._json_response(replay_payload, status=replay_status, rate_headers=rate_headers)
                except AccessError:
                    return self._json_response(
                        {"status": "error", "message": "Forbidden: Insufficient permissions to access vendor bills"},
                        status=403,
                        rate_headers=rate_headers,
                    )
            return self._json_response(
                {"status": "error", "message": "Idempotency key collision or database constraint violated"},
                status=409,
                rate_headers=rate_headers,
            )
        except Exception:
            user_env.cr.rollback()
            _logger.exception("Error creating draft vendor bill")
            return self._json_response({"status": "error", "message": "Internal server error"}, status=500, rate_headers=rate_headers)

    def _resolve_human_approval_reviewer(self, user, user_env, bill):
        """Menentukan reviewer manusia yang valid untuk activity NEED_HUMAN_APPROVAL tanpa .sudo() operasi bisnis."""
        service_user = user_env.ref('ibns_smart_ops.user_sfa_api_service', raise_if_not_found=False)
        service_user_id = service_user.id if service_user else None

        sfa_mgr_grp = user_env.ref('ibns_smart_ops.group_sfa_manager', raise_if_not_found=False)
        acc_mgr_grp = user_env.ref('account.group_account_manager', raise_if_not_found=False)
        allowed_group_ids = [grp.id for grp in (sfa_mgr_grp, acc_mgr_grp) if grp]
        if not allowed_group_ids:
            raise ValueError("Human approval reviewer group configuration is missing")

        bill_company = bill.company_id or user_env.company

        def _is_valid_reviewer(candidate):
            if not candidate or not candidate.exists() or not candidate.active or candidate.share:
                return False
            if service_user_id and candidate.id == service_user_id:
                return False
            if bill_company and bill_company not in candidate.company_ids:
                return False
            return any(gid in candidate.groups_id.ids for gid in allowed_group_ids)

        raw_param = self._get_param_safe('ibns_smart_ops.approval_reviewer_user_id')
        configured_str = str(raw_param).strip() if raw_param not in (None, False) else ''
        if configured_str:
            if not (configured_str.isascii() and configured_str.isdigit()):
                raise ValueError("Configured approval_reviewer_user_id must be a valid positive integer user ID")
            configured_id = int(configured_str)
            if configured_id <= 0:
                raise ValueError("Configured approval_reviewer_user_id must be a valid positive integer user ID")
            configured_user = user_env['res.users'].search([('id', '=', configured_id)], limit=1)
            if not _is_valid_reviewer(configured_user):
                raise ValueError("Configured human approval reviewer is invalid, inactive, or lacks required company/manager access")
            return configured_user

        excluded_ids = [uid for uid in (user.id, service_user_id) if uid]
        base_domain = [
            ('active', '=', True),
            ('share', '=', False),
            ('id', 'not in', excluded_ids),
            ('company_ids', 'in', [bill_company.id]),
        ]
        for grp in (sfa_mgr_grp, acc_mgr_grp):
            if not grp:
                continue
            candidate = user_env['res.users'].search(
                base_domain + [('groups_id', 'in', [grp.id])],
                order='id asc',
                limit=1,
            )
            if candidate:
                return candidate

        if _is_valid_reviewer(user):
            return user

        raise ValueError("No active human approval reviewer configured or available for this company")

    @http.route('/api/v1/vendor-bills/<int:bill_id>/status', type='http', auth='public', methods=['POST', 'PATCH'], csrf=False, save_session=False)
    def flag_vendor_bill_approval(self, bill_id, **post):
        """Menandai Draft Vendor Bill butuh persetujuan manusia (NEED_HUMAN_APPROVAL)."""
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        user, auth_error = self._authenticate_request()
        if auth_error:
            return self._with_rate_limit_headers(auth_error, rate_headers)

        payload, json_error = self._parse_json_payload()
        if json_error:
            return self._with_rate_limit_headers(json_error, rate_headers)

        user_env, explicit_company, env_error = self._get_user_env(user)
        if env_error:
            return self._with_rate_limit_headers(env_error, rate_headers)

        try:
            raw_reason = payload.get('reason')
            if raw_reason is not None and not isinstance(raw_reason, str):
                raise ValueError("reason must be a string")
            if isinstance(raw_reason, str) and len(raw_reason) > MAX_REASON_LENGTH:
                raise ValueError(f"reason exceeds maximum length of {MAX_REASON_LENGTH} characters")
            reason_text = raw_reason.strip() if isinstance(raw_reason, str) else ''
            reason = escape(reason_text or 'Selisih data terdeteksi oleh AI Reconciler')

            bill = user_env['account.move'].browse(bill_id)
            if not bill.exists() or bill.move_type != 'in_invoice':
                return self._json_response({"status": "error", "message": "Vendor bill not found"}, status=404, rate_headers=rate_headers)

            user_env, company_error = self._resolve_record_company(user, user_env, explicit_company, bill, "vendor bill")
            if company_error:
                return self._with_rate_limit_headers(company_error, rate_headers)
            bill = bill.with_env(user_env)

            if bill.state != 'draft':
                raise ValueError("Only draft vendor bills can be flagged for human approval")

            # Serialisasi pengecekan & pembuatan activity NEED_HUMAN_APPROVAL untuk mencegah duplikasi pada retry konkuren
            self._acquire_advisory_lock(user_env.cr, f"vb_status:{bill.id}")
            user_env.invalidate_all()
            bill = user_env['account.move'].browse(bill_id)
            if not bill.exists() or bill.move_type != 'in_invoice':
                return self._json_response({"status": "error", "message": "Vendor bill not found"}, status=404, rate_headers=rate_headers)
            if bill.state != 'draft':
                raise ValueError("Only draft vendor bills can be flagged for human approval")

            existing_activity = bill.activity_ids.filtered(
                lambda act: (act.summary or '').startswith('NEED_HUMAN_APPROVAL')
            )[:1]
            if existing_activity:
                return self._json_response(
                    {
                        "status": "success",
                        "vendor_bill_id": bill.id,
                        "approval_status": "NEED_HUMAN_APPROVAL",
                        "idempotent_replay": True,
                        "assigned_to_user_id": existing_activity.user_id.id,
                    },
                    status=200,
                    rate_headers=rate_headers,
                )

            reviewer = self._resolve_human_approval_reviewer(user, user_env, bill)

            email_from = user.email_formatted or user.email or f'"{user.name}" <noreply@ibns.local>'
            author_id = user.partner_id.id if user.partner_id else False

            bill.message_post(
                body=Markup(
                    f"<span style='color:#dc3545;font-weight:bold;'>&#9888; [NEED_HUMAN_APPROVAL]</span><br/>{reason}"
                ),
                message_type='comment',
                subtype_xmlid='mail.mt_note',
                email_from=email_from,
                author_id=author_id,
            )
            bill.activity_schedule(
                'mail.mail_activity_data_todo',
                summary='NEED_HUMAN_APPROVAL: Cek Selisih Nota Supplier',
                note=Markup(f"<b>Alasan Penahanan:</b> {reason}"),
                user_id=reviewer.id,
            )

            return self._json_response(
                {
                    "status": "success",
                    "vendor_bill_id": bill.id,
                    "approval_status": "NEED_HUMAN_APPROVAL",
                    "idempotent_replay": False,
                    "assigned_to_user_id": reviewer.id,
                },
                status=200,
                rate_headers=rate_headers,
            )
        except AccessError as err:
            user_env.cr.rollback()
            _logger.warning("AccessError flagging vendor bill %s by user %s: %s", bill_id, user.login, str(err))
            return self._json_response(
                {"status": "error", "message": "Forbidden: Insufficient permissions to update vendor bill"},
                status=403,
                rate_headers=rate_headers,
            )
        except (UserError, ValidationError, ValueError, TypeError) as err:
            user_env.cr.rollback()
            return self._json_response({"status": "error", "message": str(err)}, status=400, rate_headers=rate_headers)
        except psycopg2.IntegrityError:
            user_env.cr.rollback()
            return self._json_response(
                {"status": "error", "message": "Database constraint violated"},
                status=409,
                rate_headers=rate_headers,
            )
        except Exception:
            user_env.cr.rollback()
            _logger.exception("Error flagging vendor bill %s for human approval", bill_id)
            return self._json_response({"status": "error", "message": "Internal server error"}, status=500, rate_headers=rate_headers)
