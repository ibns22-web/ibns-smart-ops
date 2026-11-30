# -*- coding: utf-8 -*-
import json
import logging
import math
import psycopg2
from markupsafe import Markup, escape
from odoo import http, fields
from odoo.http import request, Response
from odoo.exceptions import AccessError, UserError, ValidationError
from .sfa_api import SfaApiController

_logger = logging.getLogger(__name__)


class VendorBillApiController(SfaApiController):

    @http.route('/api/v1/vendor-bills/draft', type='http', auth='public', methods=['POST'], csrf=False, save_session=False)
    def create_draft_vendor_bill(self, **post):
        """Membuat Draft Vendor Bill (in_invoice) dari hasil ekstraksi AI Reconciler."""
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        def _json_resp(data, status=200):
            return self._with_rate_limit_headers(
                Response(
                    json.dumps(data),
                    content_type="application/json;charset=utf-8",
                    status=status,
                ),
                rate_headers,
            )

        user, auth_error = self._authenticate_request()
        if auth_error:
            return self._with_rate_limit_headers(auth_error, rate_headers)

        payload, json_error = self._parse_json_payload()
        if json_error:
            return self._with_rate_limit_headers(json_error, rate_headers)

        user_env, _, env_error = self._get_user_env(user)
        if env_error:
            return self._with_rate_limit_headers(env_error, rate_headers)

        raw_idempotency_key = (
            request.httprequest.headers.get('Idempotency-Key')
            or request.httprequest.headers.get('X-Idempotency-Key')
            or payload.get('idempotency_key')
        )
        idempotency_key = None
        if raw_idempotency_key is not None:
            if isinstance(raw_idempotency_key, (bool, dict, list)):
                return _json_resp({"status": "error", "message": "Invalid idempotency_key format"}, status=400)
            idempotency_key = str(raw_idempotency_key).strip() or None

        try:
            if idempotency_key:
                existing_move = user_env['account.move'].search([
                    ('sfa_idempotency_key', '=', idempotency_key),
                ], limit=1)
                if existing_move:
                    if existing_move.move_type != 'in_invoice' or existing_move.company_id.id != user_env.company.id:
                        return _json_resp(
                            {"status": "error", "message": "Idempotency key already used for another document type"},
                            status=409,
                        )
                    return _json_resp(
                        {
                            "status": "success",
                            "vendor_bill_id": existing_move.id,
                            "bill_name": existing_move.name or '',
                            "amount_total": existing_move.amount_total,
                            "state": existing_move.state,
                            "idempotent_replay": True,
                        },
                        status=200,
                    )

            raw_vendor_name = payload.get('vendor_name') or payload.get('supplier') or ''
            if not isinstance(raw_vendor_name, str):
                raise ValueError("vendor_name must be a string")
            vendor_name = raw_vendor_name.strip()
            if not vendor_name:
                raise ValueError("vendor_name is required")

            raw_invoice_number = payload.get('invoice_number') or ''
            if not isinstance(raw_invoice_number, str):
                raise ValueError("invoice_number must be a string")
            invoice_number = raw_invoice_number.strip()

            raw_invoice_date = payload.get('invoice_date')
            if raw_invoice_date is not None and not isinstance(raw_invoice_date, str):
                raise ValueError("invoice_date must be a date string (YYYY-MM-DD)")
            invoice_date = raw_invoice_date.strip() if isinstance(raw_invoice_date, str) else ''
            if invoice_date:
                fields.Date.from_string(invoice_date)

            raw_due_date = payload.get('due_date')
            if raw_due_date is not None and not isinstance(raw_due_date, str):
                raise ValueError("due_date must be a date string (YYYY-MM-DD)")
            due_date = raw_due_date.strip() if isinstance(raw_due_date, str) else ''
            if due_date:
                fields.Date.from_string(due_date)

            items = payload.get('items') or payload.get('lines') or []
            if not isinstance(items, list):
                raise ValueError("items must be a list")

            partner = user_env['res.partner'].search([
                ('name', 'ilike', vendor_name),
                '|',
                ('company_id', '=', False),
                ('company_id', '=', user_env.company.id),
            ], limit=1)
            if not partner:
                partner = user_env['res.partner'].create({
                    'name': vendor_name,
                    'supplier_rank': 1,
                })

            journal = user_env['account.journal'].search([
                ('type', '=', 'purchase'),
                ('company_id', '=', user_env.company.id),
            ], limit=1)
            if not journal:
                raise ValueError("Purchase journal not found")

            invoice_lines = []
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("Each item in items must be a JSON object")

                qty_raw = item.get('quantity') if item.get('quantity') is not None else 1.0
                if isinstance(qty_raw, bool):
                    raise ValueError("Item quantity must be a finite number")
                quantity = float(qty_raw)
                if not math.isfinite(quantity):
                    raise ValueError("Item quantity must be a finite number")

                if item.get('unit_price') is not None:
                    price_raw = item.get('unit_price')
                elif item.get('price_unit') is not None:
                    price_raw = item.get('price_unit')
                else:
                    price_raw = 0.0
                if isinstance(price_raw, bool):
                    raise ValueError("Item unit_price must be a finite number")
                price_unit = float(price_raw)
                if not math.isfinite(price_unit):
                    raise ValueError("Item unit_price must be a finite number")

                desc_raw = item.get('description') or item.get('name') or 'Item Supplier'
                if not isinstance(desc_raw, str):
                    desc_raw = str(desc_raw)

                line_vals = {
                    'name': desc_raw.strip() or 'Item Supplier',
                    'quantity': quantity,
                    'price_unit': price_unit,
                }
                if journal.default_account_id:
                    line_vals['account_id'] = journal.default_account_id.id
                invoice_lines.append((0, 0, line_vals))

            move_vals = {
                'move_type': 'in_invoice',
                'partner_id': partner.id,
                'ref': invoice_number or False,
                'company_id': user_env.company.id,
                'journal_id': journal.id,
                'invoice_date': invoice_date or fields.Date.context_today(partner),
                'invoice_line_ids': invoice_lines,
            }
            if due_date:
                move_vals['invoice_date_due'] = due_date
            if idempotency_key:
                move_vals['sfa_idempotency_key'] = idempotency_key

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

            return _json_resp(
                {
                    "status": "success",
                    "vendor_bill_id": bill.id,
                    "bill_name": bill.name or '',
                    "amount_total": bill.amount_total,
                    "state": bill.state,
                    "idempotent_replay": False,
                },
                status=201,
            )
        except AccessError as err:
            user_env.cr.rollback()
            _logger.warning("AccessError creating draft vendor bill by user %s: %s", user.login, str(err))
            return _json_resp({"status": "error", "message": "Forbidden: Insufficient permissions to create vendor bill"}, status=403)
        except (UserError, ValidationError, ValueError, TypeError) as err:
            user_env.cr.rollback()
            return _json_resp({"status": "error", "message": str(err)}, status=400)
        except psycopg2.IntegrityError:
            user_env.cr.rollback()
            return _json_resp(
                {"status": "error", "message": "Idempotency key collision or database constraint violated"},
                status=409,
            )
        except Exception as exc:
            user_env.cr.rollback()
            _logger.exception("Error creating draft vendor bill: %s", str(exc))
            return _json_resp({"status": "error", "message": "Internal server error"}, status=500)

    @http.route('/api/v1/vendor-bills/<int:bill_id>/status', type='http', auth='public', methods=['POST', 'PATCH'], csrf=False, save_session=False)
    def flag_vendor_bill_approval(self, bill_id, **post):
        """Menandai Draft Vendor Bill butuh persetujuan manusia (NEED_HUMAN_APPROVAL)."""
        rate_headers, rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        def _json_resp(data, status=200):
            return self._with_rate_limit_headers(
                Response(
                    json.dumps(data),
                    content_type="application/json;charset=utf-8",
                    status=status,
                ),
                rate_headers,
            )

        user, auth_error = self._authenticate_request()
        if auth_error:
            return self._with_rate_limit_headers(auth_error, rate_headers)

        payload, json_error = self._parse_json_payload()
        if json_error:
            return self._with_rate_limit_headers(json_error, rate_headers)

        user_env, _, env_error = self._get_user_env(user)
        if env_error:
            return self._with_rate_limit_headers(env_error, rate_headers)

        try:
            raw_reason = payload.get('reason')
            if raw_reason is not None and not isinstance(raw_reason, str):
                raise ValueError("reason must be a string")
            reason_text = raw_reason.strip() if isinstance(raw_reason, str) else ''
            reason = escape(reason_text or 'Selisih data terdeteksi oleh AI Reconciler')

            bill = user_env['account.move'].browse(bill_id)
            if not bill.exists() or bill.move_type != 'in_invoice':
                return _json_resp({"status": "error", "message": "Vendor bill not found"}, status=404)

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
                user_id=user.id,
            )

            return _json_resp(
                {
                    "status": "success",
                    "vendor_bill_id": bill.id,
                    "approval_status": "NEED_HUMAN_APPROVAL",
                },
                status=200,
            )
        except AccessError as err:
            user_env.cr.rollback()
            _logger.warning("AccessError flagging vendor bill %s by user %s: %s", bill_id, user.login, str(err))
            return _json_resp({"status": "error", "message": "Forbidden: Insufficient permissions to update vendor bill"}, status=403)
        except (UserError, ValidationError, ValueError, TypeError) as err:
            user_env.cr.rollback()
            return _json_resp({"status": "error", "message": str(err)}, status=400)
        except psycopg2.IntegrityError:
            user_env.cr.rollback()
            return _json_resp(
                {"status": "error", "message": "Idempotency key collision or database constraint violated"},
                status=409,
            )
        except Exception as exc:
            user_env.cr.rollback()
            _logger.exception("Error flagging vendor bill %s for human approval: %s", bill_id, str(exc))
            return _json_resp({"status": "error", "message": "Internal server error"}, status=500)
