# -*- coding: utf-8 -*-
import json
import logging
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
        rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        user, auth_error = self._authenticate_request()
        if auth_error:
            return auth_error

        payload, json_error = self._parse_json_payload()
        if json_error:
            return json_error

        user_env, env_error = self._get_user_env(user)
        if env_error:
            return env_error

        idempotency_key = (
            request.httprequest.headers.get('Idempotency-Key')
            or request.httprequest.headers.get('X-Idempotency-Key')
            or payload.get('idempotency_key')
        )
        if idempotency_key:
            idempotency_key = str(idempotency_key).strip()
            existing_move = user_env['account.move'].search([
                ('sfa_idempotency_key', '=', idempotency_key),
            ], limit=1)
            if existing_move:
                if existing_move.move_type != 'in_invoice':
                    return Response(
                        json.dumps({"status": "error", "message": "Idempotency key already used for another document type"}),
                        content_type="application/json;charset=utf-8",
                        status=409,
                    )
                return Response(
                    json.dumps({
                        "status": "success",
                        "vendor_bill_id": existing_move.id,
                        "bill_name": existing_move.name,
                        "amount_total": existing_move.amount_total,
                        "state": existing_move.state,
                        "idempotent_replay": True,
                    }),
                    content_type="application/json;charset=utf-8",
                    status=200,
                )

        vendor_name = (payload.get('vendor_name') or payload.get('supplier') or '').strip()
        invoice_number = (payload.get('invoice_number') or '').strip()
        items = payload.get('items') or payload.get('lines') or []

        if not vendor_name:
            return Response(
                json.dumps({"status": "error", "message": "vendor_name is required"}),
                content_type="application/json;charset=utf-8",
                status=400,
            )

        try:
            partner = user_env['res.partner'].search([('name', 'ilike', vendor_name)], limit=1)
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
                return Response(
                    json.dumps({"status": "error", "message": "Purchase journal not found"}),
                    content_type="application/json;charset=utf-8",
                    status=400,
                )

            invoice_lines = []
            for item in items:
                line_vals = {
                    'name': item.get('description') or item.get('name') or 'Item Supplier',
                    'quantity': float(item.get('quantity', 1.0)),
                    'price_unit': float(item.get('unit_price') or item.get('price_unit') or 0.0),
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
                'invoice_date': payload.get('invoice_date') or fields.Date.context_today(partner),
                'invoice_line_ids': invoice_lines,
            }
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

            return Response(
                json.dumps({
                    "status": "success",
                    "vendor_bill_id": bill.id,
                    "bill_name": bill.name,
                    "amount_total": bill.amount_total,
                    "state": bill.state,
                    "idempotent_replay": False,
                }),
                content_type="application/json;charset=utf-8",
                status=201,
            )
        except (AccessError, UserError, ValidationError, ValueError) as err:
            user_env.cr.rollback()
            return Response(
                json.dumps({"status": "error", "message": str(err)}),
                content_type="application/json;charset=utf-8",
                status=400,
            )
        except psycopg2.IntegrityError:
            user_env.cr.rollback()
            return Response(
                json.dumps({"status": "error", "message": "Idempotency key collision or database constraint violated"}),
                content_type="application/json;charset=utf-8",
                status=409,
            )
        except Exception as exc:
            user_env.cr.rollback()
            _logger.exception("Error creating draft vendor bill: %s", str(exc))
            return Response(
                json.dumps({"status": "error", "message": "Internal server error"}),
                content_type="application/json;charset=utf-8",
                status=500,
            )

    @http.route('/api/v1/vendor-bills/<int:bill_id>/status', type='http', auth='public', methods=['POST', 'PATCH'], csrf=False, save_session=False)
    def flag_vendor_bill_approval(self, bill_id, **post):
        """Menandai Draft Vendor Bill butuh persetujuan manusia (NEED_HUMAN_APPROVAL)."""
        rate_error = self._check_rate_guard()
        if rate_error:
            return rate_error

        user, auth_error = self._authenticate_request()
        if auth_error:
            return auth_error

        payload, json_error = self._parse_json_payload()
        if json_error:
            return json_error

        user_env, env_error = self._get_user_env(user)
        if env_error:
            return env_error

        bill = user_env['account.move'].browse(bill_id)
        if not bill.exists() or bill.move_type != 'in_invoice':
            return Response(
                json.dumps({"status": "error", "message": "Vendor bill not found"}),
                content_type="application/json;charset=utf-8",
                status=404,
            )

        reason = escape(str(payload.get('reason') or 'Selisih data terdeteksi oleh AI Reconciler'))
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

        return Response(
            json.dumps({
                "status": "success",
                "vendor_bill_id": bill.id,
                "approval_status": "NEED_HUMAN_APPROVAL",
            }),
            content_type="application/json;charset=utf-8",
            status=200,
        )