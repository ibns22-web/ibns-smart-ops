# -*- coding: utf-8 -*-
import json
from odoo.tests.common import HttpCase, tagged
from odoo.addons.ibns_smart_ops.controllers import sfa_api


@tagged('post_install', '-at_install')
class TestAuditSecurityPoc(HttpCase):

    def setUp(self):
        super().setUp()
        # Bersihkan cache in-memory Rate Guard agar tidak terpengaruh tes lain
        sfa_api._rate_limit_records.clear()

        self.company = self.env.company
        self.poc_api_key = 'k9x4m2p7q1w8e5r3t6y0u2i4o6a8s1d3f5g7h9j1'

        # Aktifkan static fallback key khusus untuk sesi tes transaksi ini
        icp = self.env['ir.config_parameter'].sudo()
        icp.set_param('ibns_smart_ops.allow_static_fallback_key', 'True')
        icp.set_param('ibns_smart_ops.sfa_api_key', self.poc_api_key)

        # User Driver murni (group_sfa_user)
        self.driver_user = self.env['res.users'].sudo().create({
            'name': 'PoC Driver User',
            'login': 'poc_driver_audit',
            'email': 'poc_driver@ibns.local',
            'company_id': self.company.id,
            'company_ids': [(6, 0, [self.company.id])],
            'groups_id': [(6, 0, [self.env.ref('ibns_smart_ops.group_sfa_user').id])],
        })

        # Akun bot service bawaan modul (user_sfa_api_service -> group_sfa_api_service least privilege)
        self.service_user = self.env.ref('ibns_smart_ops.user_sfa_api_service').sudo()
        self.service_user.write({
            'active': True,
            'company_id': self.company.id,
            'company_ids': [(4, self.company.id)],
        })

    def _post_as(self, user, url, payload, extra_headers=None):
        self.env['ir.config_parameter'].sudo().set_param(
            'ibns_smart_ops.sfa_api_user_id', str(user.id)
        )
        headers = {
            'Content-Type': 'application/json',
            'X-IBNS-KEY': self.poc_api_key,
        }
        if extra_headers:
            headers.update(extra_headers)
        return self.url_open(url, data=json.dumps(payload), headers=headers)

    def test_poc_1_sync_visit_must_reject_non_customer_partner(self):
        """Bukti Celah #1: Driver tidak boleh check-in ke partner Supplier (customer_rank=0)."""
        supplier = self.env['res.partner'].sudo().create({
            'name': 'PT Supplier Bukan Outlet PoC',
            'customer_rank': 0,
            'supplier_rank': 1,
            'company_id': self.company.id,
        })
        resp = self._post_as(self.driver_user, '/api/v1/sfa/sync-visit', {
            'outlet_id': supplier.id,
            'notes': 'PoC check-in nyasar ke supplier',
        })
        self.assertIn(
            resp.status_code, (400, 404),
            f"TEMBUS: Driver berhasil check-in ke supplier (HTTP {resp.status_code}): {resp.text}"
        )

    def test_poc_2_vendor_bill_must_not_match_pure_customer(self):
        """Bukti Celah #4a: Draft Vendor Bill tidak boleh menempel ke Customer murni (supplier_rank=0)."""
        customer_only = self.env['res.partner'].sudo().create({
            'name': 'PT Maju Customer Murni PoC',
            'customer_rank': 1,
            'supplier_rank': 0,
            'company_id': self.company.id,
        })
        resp = self._post_as(self.service_user, '/api/v1/vendor-bills/draft', {
            'vendor_name': customer_only.name,
            'auto_create_vendor': False,
            'invoice_number': 'INV-POC-CUST-01',
            'items': [{'description': 'Barang Tes', 'quantity': 1, 'unit_price': 10000}],
        })
        self.assertEqual(
            resp.status_code, 400,
            f"TEMBUS: Vendor bill malah dibuat atas nama Customer murni (HTTP {resp.status_code}): {resp.text}"
        )

    def test_poc_3_vendor_bill_replay_must_reject_omitted_invoice_date(self):
        """Bukti Celah #4b: Replay idempotency key tanpa invoice_date tidak boleh lolos 200 jika sebelumnya ada tanggal."""
        vendor = self.env['res.partner'].sudo().create({
            'name': 'PT Vendor Replay Date PoC',
            'supplier_rank': 1,
            'company_id': self.company.id,
        })
        idem_key = 'poc-idem-date-bypass-001'
        base_items = [{'description': 'Item A', 'quantity': 2, 'unit_price': 50000}]

        resp1 = self._post_as(
            self.service_user,
            '/api/v1/vendor-bills/draft',
            {
                'vendor_name': vendor.name,
                'invoice_number': 'INV-DATE-01',
                'invoice_date': '2026-11-01',
                'items': base_items,
            },
            extra_headers={'X-Idempotency-Key': idem_key},
        )
        self.assertEqual(resp1.status_code, 201, f"Setup bill gagal: {resp1.text}")

        # Kirim ulang key sama tapi invoice_date dihilangkan
        resp2 = self._post_as(
            self.service_user,
            '/api/v1/vendor-bills/draft',
            {
                'vendor_name': vendor.name,
                'invoice_number': 'INV-DATE-01',
                'items': base_items,
            },
            extra_headers={'X-Idempotency-Key': idem_key},
        )
        self.assertEqual(
            resp2.status_code, 409,
            f"TEMBUS: Payload tanpa invoice_date tetap dianggap replay valid (HTTP {resp2.status_code}): {resp2.text}"
        )

    def test_poc_4_flag_approval_must_not_duplicate_or_assign_to_bot(self):
        """Bukti Celah #3: Retry /status tidak boleh menggandakan activity & tidak boleh ditugaskan ke akun bot sendiri."""
        vendor = self.env['res.partner'].sudo().create({
            'name': 'PT Vendor Approval PoC',
            'supplier_rank': 1,
            'company_id': self.company.id,
        })
        resp_create = self._post_as(self.service_user, '/api/v1/vendor-bills/draft', {
            'vendor_name': vendor.name,
            'invoice_number': 'INV-APPR-01',
            'items': [{'description': 'Item B', 'quantity': 1, 'unit_price': 25000}],
        })
        self.assertEqual(resp_create.status_code, 201, f"Setup bill gagal: {resp_create.text}")
        bill_id = resp_create.json()['vendor_bill_id']

        # Tembak endpoint /status dua kali (simulasi retry jaringan)
        r1 = self._post_as(self.service_user, f'/api/v1/vendor-bills/{bill_id}/status', {'reason': 'Selisih harga'})
        r2 = self._post_as(self.service_user, f'/api/v1/vendor-bills/{bill_id}/status', {'reason': 'Selisih harga'})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)

        bill = self.env['account.move'].sudo().browse(bill_id)
        activities = bill.activity_ids.filtered(lambda a: 'NEED_HUMAN_APPROVAL' in (a.summary or ''))
        approval_msgs = bill.message_ids.filtered(lambda m: '[NEED_HUMAN_APPROVAL]' in (m.body or ''))
        self.assertEqual(
            len(activities), 1,
            f"TEMBUS: Retry menumpuk {len(activities)} activity duplikat pada bill {bill_id}"
        )
        self.assertEqual(
            len(approval_msgs), 1,
            f"TEMBUS: Retry menumpuk {len(approval_msgs)} pesan chatter duplikat pada bill {bill_id}"
        )
        self.assertNotEqual(
            activities[0].user_id.id, self.service_user.id,
            "TEMBUS: Activity NEED_HUMAN_APPROVAL masuk ke akun bot (user_sfa_api_service), bukan manusia"
        )
        self.assertTrue(r2.json().get('idempotent_replay'))

    def test_poc_5_invoice_extreme_amount_must_return_400_not_500(self):
        """Bukti Celah #5: amount=1e300 dan 1e308 wajib ditolak 400 oleh validasi, bukan lolos lalu crash 500."""
        customer = self.env['res.partner'].sudo().create({
            'name': 'Toko Overflow PoC',
            'customer_rank': 1,
            'company_id': self.company.id,
        })
        for idx, extreme_amt in enumerate((1e300, 1e308), start=1):
            resp = self._post_as(
                self.service_user,
                '/api/v1/sfa/invoices',
                {
                    'partner_id': customer.id,
                    'amount': extreme_amt,
                    'description': f'PoC Extreme Amount {idx}',
                },
                extra_headers={'X-Idempotency-Key': f'poc-overflow-amount-00{idx}'},
            )
            self.assertEqual(
                resp.status_code, 400,
                f"TEMBUS: amount={extreme_amt} lolos validasi dan menghasilkan HTTP {resp.status_code}: {resp.text}"
            )