import json
import os
import uuid
from collections import OrderedDict
from types import SimpleNamespace
from unittest.mock import patch

import psycopg2
from odoo.addons.ibns_smart_ops.controllers import sfa_api as sfa_api_module
from odoo.addons.ibns_smart_ops.controllers.sfa_api import _rate_limit_records
from odoo.addons.ibns_smart_ops.controllers.vendor_bill_api import (
    VendorBillApiController,
)
from odoo.tests import HttpCase, tagged
from odoo.tools import config as odoo_config
from odoo.tools import mute_logger


@tagged('post_install', '-at_install')
class TestSfaSecurityHardening(HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company_a = cls.env.company
        cls.currency_id = (
            cls.env.ref('base.IDR').id
            if cls.env.ref('base.IDR', raise_if_not_found=False)
            else cls.company_a.currency_id.id
        )

        cls.manager = cls.env['res.users'].create({
            'name': 'Manajer Pengujian Keamanan',
            'login': f'sec_manager_{uuid.uuid4().hex[:8]}',
            'email': 'sec_manager@ibns.local',
            'groups_id': [
                (6, 0, [
                    cls.env.ref('base.group_user').id,
                    cls.env.ref('ibns_smart_ops.group_sfa_manager').id,
                    cls.env.ref('account.group_account_invoice').id,
                    cls.env.ref('stock.group_stock_user').id,
                ])
            ],
        })
        cls.manager_token = cls.env['res.users.apikeys'].with_user(cls.manager).sudo()._generate(
            scope='rpc',
            name=f'Security Test Key {uuid.uuid4().hex[:8]}',
            expiration_date=None,
        )

        cls.outlet = cls.env['res.partner'].create({
            'name': 'Toko Logistik Nusantara',
            'customer_rank': 1,
            'company_id': cls.company_a.id,
        })
        cls.vendor_a = cls.env['res.partner'].create({
            'name': 'PT Mitra Logistik Indonesia',
            'supplier_rank': 1,
            'company_id': cls.company_a.id,
        })

        if not cls.env['account.journal'].search([('type', '=', 'purchase'), ('company_id', '=', cls.company_a.id)], limit=1):
            expense_acc = cls.env['account.account'].create({
                'name': 'Beban Operasional Pengujian',
                'code': f'511{uuid.uuid4().hex[:4]}',
                'account_type': 'expense',
                'company_ids': [(6, 0, [cls.company_a.id])],
            })
            cls.env['account.journal'].create({
                'name': 'Jurnal Pembelian Pengujian',
                'type': 'purchase',
                'code': f'PB{uuid.uuid4().hex[:2]}',
                'company_id': cls.company_a.id,
                'default_account_id': expense_acc.id,
            })

        if not cls.env['account.journal'].search([('type', '=', 'sale'), ('company_id', '=', cls.company_a.id)], limit=1):
            income_acc = cls.env['account.account'].create({
                'name': 'Pendapatan Penjualan Pengujian',
                'code': f'411{uuid.uuid4().hex[:4]}',
                'account_type': 'income',
                'company_ids': [(6, 0, [cls.company_a.id])],
            })
            cls.env['account.journal'].create({
                'name': 'Jurnal Penjualan Pengujian',
                'type': 'sale',
                'code': f'PJ{uuid.uuid4().hex[:2]}',
                'company_id': cls.company_a.id,
                'default_account_id': income_acc.id,
            })

    def setUp(self):
        super().setUp()
        _rate_limit_records.clear()
        self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.allow_static_fallback_key', 'False')
        self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.trust_cf_connecting_ip', 'False')

    def _auth_headers(self, extra=None):
        headers = {
            'Authorization': f'Bearer {self.manager_token}',
            'Content-Type': 'application/json',
        }
        if extra:
            headers.update(extra)
        return headers

    def test_h01_proxy_ip_spoofing_and_ipaddress_validation(self):
        """Memverifikasi H-01:
        1. Left-most X-Forwarded-For spoofing ditolak (mengambil hop kanan non-trusted).
        2. Nilai non-IP pada CF-Connecting-IP / X-Forwarded-For ditolak oleh ipaddress.
        3. Peer IP non-trusted dengan proxy_mode=True mengabaikan header proxy dan memakai peer IP asli.
        4. X-Forwarded-Host + X-Forwarded-For spoofing tetap membaca REMOTE_ADDR asli sebelum ProxyFix.
        """
        with patch.dict(odoo_config.options, {'proxy_mode': True}):
            # 1. Left-most spoofing di belakang trusted proxy (127.0.0.1): 1.2.3.4 harus diabaikan, pakai 198.51.100.77
            res_xff = self.url_open(
                '/api/v1/sfa/outlets',
                headers=self._auth_headers({'X-Forwarded-For': '1.2.3.4, 198.51.100.77'}),
            )
            self.assertEqual(res_xff.status_code, 200)
            self.assertIn('198.51.100.77', _rate_limit_records)
            self.assertNotIn('1.2.3.4', _rate_limit_records)

            # 2. String non-IP pada CF-Connecting-IP dan X-Forwarded-For tidak boleh masuk memori
            _rate_limit_records.clear()
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.trust_cf_connecting_ip', 'True')
            res_bad_ip = self.url_open(
                '/api/v1/sfa/outlets',
                headers=self._auth_headers({
                    'CF-Connecting-IP': 'evil-spoof-string.invalid',
                    'X-Forwarded-For': '203.0.113.10, invalid_hop_token',
                }),
            )
            self.assertEqual(res_bad_ip.status_code, 200)
            self.assertNotIn('evil-spoof-string.invalid', _rate_limit_records)
            self.assertNotIn('203.0.113.10', _rate_limit_records)
            self.assertNotIn('invalid_hop_token', _rate_limit_records)
            self.assertIn('127.0.0.1', _rate_limit_records)

            # 3. Jika koneksi masuk bukan dari trusted proxy (mis. trusted_proxy_cidrs dikunci ke 192.0.2.254/32),
            #    header CF-Connecting-IP, X-Forwarded-For, maupun X-Forwarded-Host diabaikan sepenuhnya
            _rate_limit_records.clear()
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.trusted_proxy_cidrs', '192.0.2.254/32')
            try:
                res_untrusted = self.url_open(
                    '/api/v1/sfa/outlets',
                    headers=self._auth_headers({
                        'CF-Connecting-IP': '198.51.100.88',
                        'X-Forwarded-For': '192.0.2.254',
                        'X-Forwarded-Host': 'spoofed.example.com',
                    }),
                )
                self.assertEqual(res_untrusted.status_code, 200)
                self.assertNotIn('198.51.100.88', _rate_limit_records)
                self.assertNotIn('192.0.2.254', _rate_limit_records)
                self.assertIn('127.0.0.1', _rate_limit_records)
            finally:
                self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.trusted_proxy_cidrs', False)
                self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.trust_cf_connecting_ip', 'False')

    def test_h02_rate_limiter_ordered_dict_lru_eviction(self):
        """Memverifikasi H-02: _rate_limit_records memakai OrderedDict dengan batas MAX_TRACKED_IPS dan LRU eviction."""
        self.assertIsInstance(_rate_limit_records, OrderedDict)
        self.assertEqual(sfa_api_module.MAX_TRACKED_IPS, 10000)

        with patch.dict(odoo_config.options, {'proxy_mode': True}), \
             patch.object(sfa_api_module, 'MAX_TRACKED_IPS', 3):
            for ip in ('203.0.113.1', '203.0.113.2', '203.0.113.3'):
                res = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers({'X-Forwarded-For': ip}))
                self.assertEqual(res.status_code, 200)
            self.assertEqual(list(_rate_limit_records.keys()), ['203.0.113.1', '203.0.113.2', '203.0.113.3'])

            # Sentuh 203.0.113.1 agar berpindah ke posisi MRU; 203.0.113.2 menjadi LRU
            res_touch = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers({'X-Forwarded-For': '203.0.113.1'}))
            self.assertEqual(res_touch.status_code, 200)

            # IP ke-4 masuk -> 203.0.113.2 harus ter-evict dan jumlah key tetap <= 3
            res_4 = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers({'X-Forwarded-For': '203.0.113.4'}))
            self.assertEqual(res_4.status_code, 200)
            self.assertEqual(len(_rate_limit_records), 3)
            self.assertNotIn('203.0.113.2', _rate_limit_records)
            self.assertIn('203.0.113.1', _rate_limit_records)
            self.assertIn('203.0.113.4', _rate_limit_records)

    def test_h03_auth_scheme_and_static_fallback_key_policy(self):
        """Memverifikasi H-03 & L-03:
        1. Header Authorization tanpa awalan 'Bearer ' (Basic, Token, raw token) ditolak HTTP 401.
        2. Env SFA_API_SECRET_KEY nonaktif secara default, dan jika diaktifkan tetap menolak
           placeholder maupun panjang < 32 karakter.
        """
        for bad_auth in ('Basic dXNlcjpwYXNz', f'Token {self.manager_token}', self.manager_token):
            res = self.url_open('/api/v1/sfa/outlets', headers={'Authorization': bad_auth})
            self.assertEqual(res.status_code, 401, f"Header Authorization '{bad_auth[:12]}' harus ditolak 401")

        valid_env_secret = f"prod_env_integration_key_{uuid.uuid4().hex}"
        with patch.dict(os.environ, {'SFA_API_SECRET_KEY': valid_env_secret}):
            # Default allow_static_fallback_key=False -> ditolak
            res_off = self.url_open('/api/v1/sfa/outlets', headers={'Authorization': f'Bearer {valid_env_secret}'})
            self.assertEqual(res_off.status_code, 401)

            try:
                self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.allow_static_fallback_key', 'True')

                # Env key valid >= 32 chars -> diterima
                res_on = self.url_open('/api/v1/sfa/outlets', headers={'Authorization': f'Bearer {valid_env_secret}'})
                self.assertEqual(res_on.status_code, 200)

                # Key berulang / low-entropy atau placeholder ditolak
                for weak_key in ('a' * 32, 'change_this_to_a_random_64_character_hex_token', 'short_key_12345'):
                    with patch.dict(os.environ, {'SFA_API_SECRET_KEY': weak_key}):
                        res_weak = self.url_open('/api/v1/sfa/outlets', headers={'Authorization': f'Bearer {weak_key}'})
                        self.assertEqual(res_weak.status_code, 401, f"Weak/placeholder key '{weak_key}' harus ditolak")
            finally:
                self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.allow_static_fallback_key', 'False')

    def test_m01_vendor_bill_multi_company_isolation(self):
        """Memverifikasi M-01 (#4): Isolasi multi-company pada vendor_bill_api.py."""
        company_b = self.env['res.company'].create({
            'name': 'PT Logistik Cabang Surabaya',
            'currency_id': self.currency_id,
        })
        expense_b = self.env['account.account'].create({
            'name': 'Beban Pembelian Surabaya',
            'code': f'522{uuid.uuid4().hex[:4]}',
            'account_type': 'expense',
            'company_ids': [(6, 0, [company_b.id])],
        })
        payable_b = self.env['account.account'].create({
            'name': 'Utang Usaha Surabaya',
            'code': f'212{uuid.uuid4().hex[:4]}',
            'account_type': 'liability_payable',
            'company_ids': [(6, 0, [company_b.id])],
            'reconcile': True,
        })
        journal_b = self.env['account.journal'].create({
            'name': 'Pembelian Cabang Surabaya',
            'type': 'purchase',
            'code': f'PBS{uuid.uuid4().hex[:1]}',
            'company_id': company_b.id,
            'default_account_id': expense_b.id,
        })
        self.manager.write({'company_ids': [(4, company_b.id)]})

        vendor_b = self.env['res.partner'].create({
            'name': 'CV Pemasok Jawa Timur',
            'supplier_rank': 1,
            'company_id': company_b.id,
            'property_account_payable_id': payable_b.id,
        })
        bill_b = self.env['account.move'].with_company(company_b).create({
            'move_type': 'in_invoice',
            'partner_id': vendor_b.id,
            'company_id': company_b.id,
            'journal_id': journal_b.id,
            'invoice_line_ids': [(0, 0, {
                'name': 'Suku Cadang Truk',
                'quantity': 2.0,
                'price_unit': 500000.0,
                'account_id': expense_b.id,
            })],
        })

        # 1. Flag status bill milik Company B dengan X-Company-Id = Company A -> ditolak 400 Company mismatch
        initial_msgs = len(bill_b.message_ids)
        res_mismatch = self.url_open(
            f'/api/v1/vendor-bills/{bill_b.id}/status',
            data=json.dumps({'reason': 'Coba lintas perusahaan'}),
            headers=self._auth_headers({'X-Company-Id': str(self.company_a.id)}),
        )
        self.assertEqual(res_mismatch.status_code, 400)
        self.assertIn('company mismatch', res_mismatch.json().get('message', '').lower())
        self.assertEqual(len(bill_b.message_ids), initial_msgs)

        # 2. Flag status bill milik Company B dengan X-Company-Id = Company B -> berhasil 200
        res_ok = self.url_open(
            f'/api/v1/vendor-bills/{bill_b.id}/status',
            data=json.dumps({'reason': 'Selisih harga nota Rp 50.000'}),
            headers=self._auth_headers({'X-Company-Id': str(company_b.id)}),
        )
        self.assertEqual(res_ok.status_code, 200)
        self.assertEqual(res_ok.json().get('approval_status'), 'NEED_HUMAN_APPROVAL')

        # 3. auto_create_vendor pada Company B wajib mengikat company_id = company_b.id
        new_vendor_name = f"CV Pemasok Baru {uuid.uuid4().hex[:6]}"
        res_auto = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': new_vendor_name,
                'auto_create_vendor': True,
                'invoice_number': 'INV-SBY-001',
                'items': [{'description': 'Oli Mesin Diesel', 'quantity': 3, 'unit_price': 250000}],
            }),
            headers=self._auth_headers({'X-Company-Id': str(company_b.id)}),
        )
        self.assertEqual(res_auto.status_code, 201)
        created_partner = self.env['res.partner'].search([('name', '=', new_vendor_name)], limit=1)
        self.assertTrue(created_partner)
        self.assertEqual(created_partner.company_id.id, company_b.id)
        self.assertEqual(created_partner.supplier_rank, 1)

    def test_m02_vendor_bill_strict_validation_and_exact_vendor_lookup(self):
        """Memverifikasi M-02 (#5): Pencocokan vendor eksak (=ilike), auto_create_vendor opt-in, serta validasi items/qty/price."""
        base_items = [{'description': 'Kabel NYA 2.5mm', 'quantity': 5, 'unit_price': 100000}]

        # 1. Substring 'Mitra' dan wildcard '%' tidak boleh cocok ke 'PT Mitra Logistik Indonesia' -> HTTP 400
        for bad_vendor in ('Mitra', '%', 'Vendor Tidak Terdaftar'):
            res_not_found = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({'vendor_name': bad_vendor, 'items': base_items}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_not_found.status_code, 400, f"Vendor '{bad_vendor}' tanpa auto_create_vendor harus ditolak 400")

        # 2. Exact case-insensitive match berhasil -> HTTP 201 dalam status draft
        res_exact = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': 'pt mitra logistik indonesia',
                'invoice_number': 'INV-MTR-2026-01',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_exact.status_code, 201)
        self.assertEqual(res_exact.json().get('state'), 'draft')

        # 3. auto_create_vendor non-boolean ditolak HTTP 400
        res_bad_flag = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': 'PT Baru',
                'auto_create_vendor': 'true',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_bad_flag.status_code, 400)

        # 4. Items kosong, quantity <= 0, dan unit_price < 0 ditolak HTTP 400
        invalid_payloads = [
            {'vendor_name': self.vendor_a.name, 'items': []},
            {'vendor_name': self.vendor_a.name},
            {'vendor_name': self.vendor_a.name, 'items': [{'description': 'Item', 'quantity': 0, 'unit_price': 10000}]},
            {'vendor_name': self.vendor_a.name, 'items': [{'description': 'Item', 'quantity': -1, 'unit_price': 10000}]},
            {'vendor_name': self.vendor_a.name, 'items': [{'description': 'Item', 'quantity': 1, 'unit_price': -500}]},
        ]
        for bad_payload in invalid_payloads:
            res_invalid = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps(bad_payload),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_invalid.status_code, 400)

        # 5. unit_price == 0 diperbolehkan (mis. item bonus/free)
        res_zero_price = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'items': [{'description': 'Bonus Kemasan', 'quantity': 1, 'unit_price': 0}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_zero_price.status_code, 201)

    def test_m03_vendor_bill_and_sale_order_idempotency_race_recovery(self):
        """Memverifikasi M-03 (#6):
        1. IntegrityError pada vendor_bill_api mengembalikan HTTP 200 idempotent_replay jika payload cocok,
           dan HTTP 409 jika payload berbeda.
        2. Race pada sale_order_id saat invoice sudah terbuat di transaksi paralel mengembalikan HTTP 200 replay,
           bukan HTTP 400 'No invoiceable lines found'.
        """
        # Bagian 1: Vendor Bill IntegrityError recovery
        vb_key = f"vb_race_{uuid.uuid4().hex}"
        vb_payload = {
            'vendor_name': self.vendor_a.name,
            'invoice_number': 'INV-VB-RACE-01',
            'items': [{'description': 'Jasa Pengiriman Darat', 'quantity': 2, 'unit_price': 300000}],
        }
        res_vb_1 = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps(vb_payload),
            headers=self._auth_headers({'Idempotency-Key': vb_key}),
        )
        self.assertEqual(res_vb_1.status_code, 201)
        vb_id = res_vb_1.json()['vendor_bill_id']

        call_count = [0]
        orig_search = type(self.env['account.move']).search

        def mock_vb_search(self_model, domain, *args, **kwargs):
            if any(isinstance(c, (list, tuple)) and c[0] == 'sfa_idempotency_key' for c in domain):
                call_count[0] += 1
                if call_count[0] == 1:
                    return self_model.browse()
            return orig_search(self_model, domain, *args, **kwargs)

        with patch.object(type(self.env['account.move']), 'search', side_effect=mock_vb_search, autospec=True), \
             mute_logger('odoo.sql_db'):
            res_vb_race = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps(vb_payload),
                headers=self._auth_headers({'Idempotency-Key': vb_key}),
            )
        self.assertEqual(res_vb_race.status_code, 200)
        self.assertEqual(res_vb_race.json().get('vendor_bill_id'), vb_id)
        self.assertTrue(res_vb_race.json().get('idempotent_replay'))

        # Mismatch payload pada replay vendor bill -> HTTP 409
        vb_diff = dict(vb_payload, invoice_number='INV-VB-DIFFERENT')
        res_vb_mismatch = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps(vb_diff),
            headers=self._auth_headers({'Idempotency-Key': vb_key}),
        )
        self.assertEqual(res_vb_mismatch.status_code, 409)

        # Bagian 2: Sale Order concurrent idempotency (saat SO sudah terfaktur oleh request paralel lebih dulu)
        product = self.env['product.product'].create({
            'name': 'Produk Race Idempotency',
            'type': 'consu',
            'list_price': 150000.0,
            'taxes_id': False,
        })
        so = self.env['sale.order'].create({
            'partner_id': self.outlet.id,
            'company_id': self.company_a.id,
            'order_line': [(0, 0, {
                'product_id': product.id,
                'product_uom_qty': 1.0,
                'price_unit': 150000.0,
                'tax_id': False,
            })],
        })
        so.action_confirm()

        so_key = f"so_race_{uuid.uuid4().hex}"
        res_so_1 = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({'partner_id': self.outlet.id, 'sale_order_id': so.id}),
            headers=self._auth_headers({'X-Idempotency-Key': so_key}),
        )
        self.assertEqual(res_so_1.status_code, 201)
        so_inv_id = res_so_1.json()['invoice_id']

        # Simulasikan search pra-create belum melihat invoice sementara _create_invoices mengembalikan []
        so_calls = [0]

        def mock_so_search(self_model, domain, *args, **kwargs):
            if any(isinstance(c, (list, tuple)) and c[0] == 'sfa_idempotency_key' for c in domain):
                so_calls[0] += 1
                if so_calls[0] <= 2:
                    return self_model.browse()
            return orig_search(self_model, domain, *args, **kwargs)

        with patch.object(type(self.env['account.move']), 'search', side_effect=mock_so_search, autospec=True):
            res_so_race = self.url_open(
                '/api/v1/sfa/invoices',
                data=json.dumps({'partner_id': self.outlet.id, 'sale_order_id': so.id}),
                headers=self._auth_headers({'X-Idempotency-Key': so_key}),
            )
        self.assertEqual(res_so_race.status_code, 200)
        self.assertEqual(res_so_race.json().get('invoice_id'), so_inv_id)
        self.assertTrue(res_so_race.json().get('idempotent_replay'))

    def test_l01_l02_payload_and_field_bounds_hardening(self):
        """Memverifikasi L-01 & L-02 (#7): Pembatasan ukuran payload (413), jumlah items, serta panjang string."""
        # 1. Payload melebihi batas MAX_PAYLOAD_BYTES -> HTTP 413
        with patch.object(sfa_api_module, 'MAX_PAYLOAD_BYTES', 256):
            big_body = json.dumps({'outlet_id': self.outlet.id, 'notes': 'X' * 300})
            res_413 = self.url_open('/api/v1/sfa/sync-visit', data=big_body, headers=self._auth_headers())
            self.assertEqual(res_413.status_code, 413)

        # 2. notes melebihi batas atau bukan string -> HTTP 400
        res_long_notes = self.url_open(
            '/api/v1/sfa/sync-visit',
            data=json.dumps({'outlet_id': self.outlet.id, 'notes': 'N' * (sfa_api_module.MAX_NOTES_LENGTH + 1)}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_long_notes.status_code, 400)

        res_dict_notes = self.url_open(
            '/api/v1/sfa/sync-visit',
            data=json.dumps({'outlet_id': self.outlet.id, 'notes': {'nested': True}}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_dict_notes.status_code, 400)

        # 3. description & idempotency_key melebihi batas pada create_invoice -> HTTP 400
        res_long_desc = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({
                'partner_id': self.outlet.id,
                'amount': 50000,
                'description': 'D' * (sfa_api_module.MAX_DESCRIPTION_LENGTH + 1),
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_long_desc.status_code, 400)

        res_long_idem = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({'partner_id': self.outlet.id, 'amount': 50000}),
            headers=self._auth_headers({'X-Idempotency-Key': 'K' * (sfa_api_module.MAX_IDEMPOTENCY_KEY_LENGTH + 1)}),
        )
        self.assertEqual(res_long_idem.status_code, 400)

        # 4. Vendor Bill: items > MAX_VENDOR_BILL_ITEMS dan reason > MAX_REASON_LENGTH -> HTTP 400
        too_many_items = [
            {'description': 'Barang', 'quantity': 1, 'unit_price': 1000}
            for _ in range(sfa_api_module.MAX_VENDOR_BILL_ITEMS + 1)
        ]
        res_many_items = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({'vendor_name': self.vendor_a.name, 'items': too_many_items}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_many_items.status_code, 400)

        res_bill_ok = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'items': [{'description': 'Ongkos Kirim', 'quantity': 1, 'unit_price': 75000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_bill_ok.status_code, 201)
        bill_id = res_bill_ok.json()['vendor_bill_id']

        res_long_reason = self.url_open(
            f'/api/v1/vendor-bills/{bill_id}/status',
            data=json.dumps({'reason': 'R' * (sfa_api_module.MAX_REASON_LENGTH + 1)}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_long_reason.status_code, 400)

    def test_cross_document_idempotency_replay_blocked(self):
        """Memverifikasi isolasi idempotency lintas tipe dokumen (in_invoice vs out_invoice) dan detail replay vendor bill."""
        # 1. Draft Vendor Bill (in_invoice) -> tidak boleh direplay oleh /api/v1/sfa/invoices (out_invoice)
        cross_key_vb = f"cross_vb_{uuid.uuid4().hex}"
        res_vb = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_number': 'INV-CROSS-01',
                'invoice_date': '2026-12-01',
                'due_date': '2026-12-30',
                'items': [{'description': 'Jasa Angkut', 'quantity': 1, 'unit_price': 200000}],
            }),
            headers=self._auth_headers({'Idempotency-Key': cross_key_vb}),
        )
        self.assertEqual(res_vb.status_code, 201)

        res_inv_cross = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({'partner_id': self.vendor_a.id, 'amount': 200000.0}),
            headers=self._auth_headers({'X-Idempotency-Key': cross_key_vb}),
        )
        self.assertEqual(res_inv_cross.status_code, 409)
        self.assertIn('another document type', res_inv_cross.json().get('message', '').lower())

        # 2. Replay vendor bill dengan description atau tanggal berbeda -> HTTP 409
        res_vb_diff_desc = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_number': 'INV-CROSS-01',
                'invoice_date': '2026-12-01',
                'due_date': '2026-12-30',
                'items': [{'description': 'Deskripsi Berbeda', 'quantity': 1, 'unit_price': 200000}],
            }),
            headers=self._auth_headers({'Idempotency-Key': cross_key_vb}),
        )
        self.assertEqual(res_vb_diff_desc.status_code, 409)

        res_vb_diff_date = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_number': 'INV-CROSS-01',
                'invoice_date': '2026-12-02',
                'due_date': '2026-12-30',
                'items': [{'description': 'Jasa Angkut', 'quantity': 1, 'unit_price': 200000}],
            }),
            headers=self._auth_headers({'Idempotency-Key': cross_key_vb}),
        )
        self.assertEqual(res_vb_diff_date.status_code, 409)

        # 3. Customer Invoice (out_invoice) -> tidak boleh direplay oleh /api/v1/vendor-bills/draft
        cross_key_inv = f"cross_inv_{uuid.uuid4().hex}"
        res_inv = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({'partner_id': self.outlet.id, 'amount': 150000.0}),
            headers=self._auth_headers({'X-Idempotency-Key': cross_key_inv}),
        )
        self.assertEqual(res_inv.status_code, 201)

        res_vb_cross = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'items': [{'description': 'Jasa', 'quantity': 1, 'unit_price': 150000}],
            }),
            headers=self._auth_headers({'Idempotency-Key': cross_key_inv}),
        )
        self.assertEqual(res_vb_cross.status_code, 409)
        self.assertIn('another document type', res_vb_cross.json().get('message', '').lower())

    def test_negative_sale_order_credit_note_rejected(self):
        """Memverifikasi SO bertotal negatif yang menghasilkan out_refund ditolak HTTP 400 dan di-rollback."""
        product = self.env['product.product'].create({
            'name': 'Retur / Diskon Negatif',
            'type': 'consu',
            'invoice_policy': 'order',
            'list_price': 100000.0,
            'taxes_id': False,
        })
        neg_so = self.env['sale.order'].create({
            'partner_id': self.outlet.id,
            'company_id': self.company_a.id,
            'order_line': [(0, 0, {
                'product_id': product.id,
                'product_uom_qty': 1.0,
                'price_unit': -100000.0,
                'tax_id': False,
            })],
        })
        neg_so.action_confirm()

        res = self.url_open(
            '/api/v1/sfa/invoices',
            data=json.dumps({'partner_id': self.outlet.id, 'sale_order_id': neg_so.id}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn('credit note', res.json().get('message', '').lower())
        neg_so.invalidate_recordset()
        self.assertFalse(neg_so.invoice_ids)

        # Verifikasi guard eksplisit move.move_type != 'out_invoice' saat _create_invoices mengembalikan out_refund
        dummy_refund = self.env['account.move'].create({
            'move_type': 'out_refund',
            'partner_id': self.outlet.id,
            'company_id': self.company_a.id,
            'invoice_line_ids': [(0, 0, {'name': 'Mock Refund Line', 'price_unit': 50000.0})],
        })
        with patch.object(type(self.env['sale.order']), '_create_invoices', return_value=dummy_refund):
            res_refund = self.url_open(
                '/api/v1/sfa/invoices',
                data=json.dumps({'partner_id': self.outlet.id, 'sale_order_id': neg_so.id}),
                headers=self._auth_headers(),
            )
        self.assertEqual(res_refund.status_code, 400)
        self.assertIn('not supported', res_refund.json().get('message', '').lower())

    def test_strict_positive_integer_ids_reject_floats_and_non_positive(self):
        """Memverifikasi ID float (12.9, 12.0, 0.5), <= 0, dan string non-integer ditolak HTTP 400."""
        bad_ids = [12.9, 12.0, 0.5, 0, -1, '12.9', '-5', '0', '']
        for bad_id in bad_ids:
            res_visit = self.url_open(
                '/api/v1/sfa/sync-visit',
                data=json.dumps({'outlet_id': bad_id, 'notes': 'Float ID test'}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_visit.status_code, 400, f"outlet_id {bad_id!r} harus ditolak 400")

            res_partner = self.url_open(
                '/api/v1/sfa/invoices',
                data=json.dumps({'partner_id': bad_id, 'amount': 50000}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_partner.status_code, 400, f"partner_id {bad_id!r} harus ditolak 400")

            res_so = self.url_open(
                '/api/v1/sfa/invoices',
                data=json.dumps({'partner_id': self.outlet.id, 'sale_order_id': bad_id}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_so.status_code, 400, f"sale_order_id {bad_id!r} harus ditolak 400")

    def test_vendor_lookup_prioritizes_company_then_supplier_rank(self):
        """Memverifikasi _find_vendor_partner memprioritaskan company aktif dulu lalu supplier_rank tertinggi."""
        shared_name = f"PT Kembar Nusantara {uuid.uuid4().hex[:6]}"
        customer_same_name = self.env['res.partner'].create({
            'name': shared_name,
            'customer_rank': 5,
            'supplier_rank': 0,
            'company_id': self.company_a.id,
        })
        vendor_same_name = self.env['res.partner'].create({
            'name': shared_name,
            'customer_rank': 0,
            'supplier_rank': 1,
            'company_id': self.company_a.id,
        })
        global_vendor = self.env['res.partner'].create({
            'name': shared_name,
            'customer_rank': 0,
            'supplier_rank': 10,
            'company_id': False,
        })
        self.assertLess(customer_same_name.id, vendor_same_name.id)

        res = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': shared_name,
                'items': [{'description': 'Pengadaan Barang', 'quantity': 1, 'unit_price': 125000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res.status_code, 201)
        bill = self.env['account.move'].browse(res.json()['vendor_bill_id'])
        self.assertEqual(bill.partner_id.id, vendor_same_name.id)
        self.assertNotEqual(bill.partner_id.id, customer_same_name.id)
        self.assertNotEqual(bill.partner_id.id, global_vendor.id)

    def test_vendor_bill_status_requires_draft_and_clean_integrity_error(self):
        """Memverifikasi /status menolak bill non-draft (400), tanggal cacat (400), dan pesan IntegrityError bersih."""
        # 1. Tanggal dengan trailing teks harus ditolak 400
        res_bad_date = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_date': '2026-12-01garbage',
                'items': [{'description': 'Barang', 'quantity': 1, 'unit_price': 50000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_bad_date.status_code, 400)

        # 2. Buat draft bill, uji IntegrityError pada /status lalu post bill dan pastikan /status menolak non-draft
        res_draft = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_date': '2026-12-01',
                'items': [{'description': 'Barang Uji Status', 'quantity': 1, 'unit_price': 80000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_draft.status_code, 201)
        bill = self.env['account.move'].browse(res_draft.json()['vendor_bill_id'])

        with patch.object(
            type(self.env['account.move']),
            'message_post',
            side_effect=psycopg2.IntegrityError('mocked constraint violation'),
        ):
            res_ie = self.url_open(
                f'/api/v1/vendor-bills/{bill.id}/status',
                data=json.dumps({'reason': 'Test constraint'}),
                headers=self._auth_headers(),
            )
        self.assertEqual(res_ie.status_code, 409)
        self.assertEqual(res_ie.json().get('message'), 'Database constraint violated')

        bill.action_post()
        res_posted = self.url_open(
            f'/api/v1/vendor-bills/{bill.id}/status',
            data=json.dumps({'reason': 'Coba flag bill posted'}),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_posted.status_code, 400)
        self.assertIn('draft', res_posted.json().get('message', '').lower())

    def test_static_fallback_inactive_configured_user_fails_closed(self):
        """Memverifikasi sfa_api_user_id nonaktif tidak fallback diam-diam ke user_sfa_api_service."""
        inactive_user = self.env['res.users'].create({
            'name': 'User Fallback Nonaktif',
            'login': f'inactive_fb_{uuid.uuid4().hex[:8]}',
            'email': 'inactive_fb@ibns.local',
            'groups_id': [(6, 0, [self.env.ref('base.group_user').id, self.env.ref('ibns_smart_ops.group_sfa_user').id])],
        })
        inactive_user.write({'active': False})
        fallback_secret = f"strict_fallback_secret_{uuid.uuid4().hex}"
        try:
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.allow_static_fallback_key', 'True')
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.sfa_api_user_id', str(inactive_user.id))
            with patch.dict(os.environ, {'SFA_API_SECRET_KEY': fallback_secret}):
                res = self.url_open('/api/v1/sfa/outlets', headers={'Authorization': f'Bearer {fallback_secret}'})
            self.assertEqual(res.status_code, 401)
        finally:
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.allow_static_fallback_key', 'False')
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.sfa_api_user_id', False)

    def test_sfa_user_partner_read_vs_customer_only_write(self):
        """Memverifikasi pemisahan ir.rule res.partner untuk group_sfa_user: read company OK, write hanya customer_rank > 0."""
        from odoo.exceptions import AccessError
        driver = self.env['res.users'].create({
            'name': 'Driver Audit Rule',
            'login': f'driver_rule_{uuid.uuid4().hex[:8]}',
            'email': 'driver_rule@ibns.local',
            'company_id': self.company_a.id,
            'company_ids': [(6, 0, [self.company_a.id])],
            'groups_id': [(6, 0, [self.env.ref('ibns_smart_ops.group_sfa_user').id])],
        })
        pure_supplier = self.env['res.partner'].create({
            'name': 'PT Pemasok Murni Rule Test',
            'customer_rank': 0,
            'supplier_rank': 1,
            'company_id': self.company_a.id,
        })
        # Read partner sendiri dan partner supplier dalam company harus tetap diizinkan
        self.assertEqual(driver.partner_id.with_user(driver).read(['name'])[0]['id'], driver.partner_id.id)
        self.assertEqual(pure_supplier.with_user(driver).read(['name'])[0]['id'], pure_supplier.id)

        # Write ke partner supplier murni via ORM harus ditolak AccessError, sedangkan ke customer diizinkan
        with self.assertRaises(AccessError):
            pure_supplier.with_user(driver).write({'comment': 'Should be blocked'})
        self.outlet.with_user(driver).write({'comment': 'Allowed customer note'})

    def test_service_user_least_privilege_no_unlink(self):
        """Memverifikasi user_sfa_api_service berada di group_sfa_api_service tanpa group_sfa_manager atau hak unlink."""
        service_user = self.env.ref('ibns_smart_ops.user_sfa_api_service').sudo()
        self.assertTrue(service_user.has_group('ibns_smart_ops.group_sfa_api_service'))
        self.assertFalse(service_user.has_group('ibns_smart_ops.group_sfa_manager'))
        self.assertFalse(service_user.has_group('stock.group_stock_user'))
        self.assertFalse(service_user.has_group('account.group_account_invoice'))
        for model_name in ('res.partner', 'stock.picking', 'stock.move', 'stock.picking.type', 'stock.location', 'account.move'):
            self.assertFalse(
                self.env[model_name].with_user(service_user).has_access('unlink'),
                f"user_sfa_api_service tidak boleh memiliki has_access('unlink') pada {model_name}",
            )

    def test_vendor_bill_idempotency_dates_legitimate_retry_vs_mismatch(self):
        """Memverifikasi retry sah tanpa tanggal tetap 200 meski Odoo isi default date/payment term,
        sedangkan penghilangan/penambahan invoice_date atau due_date pada replay ditolak 409."""
        pay_term = self.env['account.payment.term'].create({
            'name': 'Net 30 PoC Test',
            'line_ids': [(0, 0, {'value': 'percent', 'value_amount': 100.0, 'nb_days': 30})],
        })
        vendor_with_term = self.env['res.partner'].create({
            'name': f'PT Vendor Term {uuid.uuid4().hex[:6]}',
            'supplier_rank': 1,
            'property_supplier_payment_term_id': pay_term.id,
            'company_id': self.company_a.id,
        })
        items = [{'description': 'Jasa Ekspedisi', 'quantity': 1, 'unit_price': 100000}]

        # 1. Legitimate retry: Request 1 dan Request 2 sama-sama tidak mengirim invoice_date & due_date
        key_no_dates = f"vb_no_dates_{uuid.uuid4().hex}"
        r1 = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({'vendor_name': vendor_with_term.name, 'invoice_number': 'INV-ND-01', 'items': items}),
            headers=self._auth_headers({'X-Idempotency-Key': key_no_dates}),
        )
        self.assertEqual(r1.status_code, 201)
        bill_no_dates = self.env['account.move'].browse(r1.json()['vendor_bill_id'])
        self.assertTrue(bill_no_dates.invoice_date)
        self.assertTrue(bill_no_dates.invoice_date_due)

        r2_retry = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({'vendor_name': vendor_with_term.name, 'invoice_number': 'INV-ND-01', 'items': items}),
            headers=self._auth_headers({'X-Idempotency-Key': key_no_dates}),
        )
        self.assertEqual(r2_retry.status_code, 200)
        self.assertTrue(r2_retry.json().get('idempotent_replay'))
        self.assertEqual(r2_retry.json().get('vendor_bill_id'), bill_no_dates.id)

        # 2. Replay mismatch: Request 1 tanpa tanggal, Request 2 tiba-tiba menyisipkan invoice_date -> 409
        r3_add_date = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': vendor_with_term.name,
                'invoice_number': 'INV-ND-01',
                'invoice_date': '2026-12-01',
                'items': items,
            }),
            headers=self._auth_headers({'X-Idempotency-Key': key_no_dates}),
        )
        self.assertEqual(r3_add_date.status_code, 409)

        # 3. Replay mismatch: Request 1 mengirim due_date, Request 2 menghilangkan due_date -> 409
        key_with_due = f"vb_with_due_{uuid.uuid4().hex}"
        r_due_1 = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': vendor_with_term.name,
                'invoice_number': 'INV-DUE-01',
                'invoice_date': '2026-12-01',
                'due_date': '2026-12-20',
                'items': items,
            }),
            headers=self._auth_headers({'X-Idempotency-Key': key_with_due}),
        )
        self.assertEqual(r_due_1.status_code, 201)

        r_due_omit = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': vendor_with_term.name,
                'invoice_number': 'INV-DUE-01',
                'invoice_date': '2026-12-01',
                'items': items,
            }),
            headers=self._auth_headers({'X-Idempotency-Key': key_with_due}),
        )
        self.assertEqual(r_due_omit.status_code, 409)

    def test_vendor_bill_extreme_amounts_and_subtotal_overflow_return_400(self):
        """Memverifikasi nilai ekstrem (1e15, 1e300, 1e308) dan overflow subtotal baris ditolak bersih HTTP 400."""
        bad_items_cases = [
            [{'description': 'Qty Ekstrem', 'quantity': 1e308, 'unit_price': 1}],
            [{'description': 'Price Ekstrem', 'quantity': 1, 'unit_price': 1e308}],
            [{'description': 'Price Melebihi Batas', 'quantity': 1, 'unit_price': 1e15}],
            [{'description': 'Subtotal Melebihi Batas', 'quantity': 1e7, 'unit_price': 1e7}],
        ]
        for bad_items in bad_items_cases:
            res = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({'vendor_name': self.vendor_a.name, 'items': bad_items}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res.status_code, 400, f"Payload ekstrem {bad_items!r} harus ditolak HTTP 400")

    def test_vendor_bill_approval_reviewer_param_fail_closed(self):
        """Memverifikasi approval_reviewer_user_id menunjuk reviewer manusia dan gagal bersih jika dikonfigurasi ke akun bot."""
        res_bill = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'items': [{'description': 'Ongkos Muat', 'quantity': 1, 'unit_price': 50000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_bill.status_code, 201)
        bill_id = res_bill.json()['vendor_bill_id']
        service_user = self.env.ref('ibns_smart_ops.user_sfa_api_service').sudo()
        human_reviewer = self.env['res.users'].create({
            'name': 'Human Reviewer Manager',
            'login': f'human_rev_{uuid.uuid4().hex[:8]}',
            'email': 'human_rev@ibns.local',
            'company_id': self.company_a.id,
            'company_ids': [(6, 0, [self.company_a.id])],
            'groups_id': [(6, 0, [self.env.ref('ibns_smart_ops.group_sfa_manager').id])],
        })

        company_c = self.env['res.company'].create({
            'name': 'PT Logistik Perusahaan Lain',
            'currency_id': self.currency_id,
        })
        cross_company_reviewer = self.env['res.users'].create({
            'name': 'Cross Company Reviewer',
            'login': f'cross_rev_{uuid.uuid4().hex[:8]}',
            'email': 'cross_rev@ibns.local',
            'company_id': company_c.id,
            'company_ids': [(6, 0, [company_c.id])],
            'groups_id': [(6, 0, [self.env.ref('ibns_smart_ops.group_sfa_manager').id])],
        })

        try:
            # Konfigurasi menunjuk akun bot harus ditolak 400 fail-closed
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.approval_reviewer_user_id', str(service_user.id))
            res_bot_cfg = self.url_open(
                f'/api/v1/vendor-bills/{bill_id}/status',
                data=json.dumps({'reason': 'Cek reviewer bot'}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_bot_cfg.status_code, 400)

            # Konfigurasi menunjuk user lintas-company (tidak terlihat oleh caller) harus ditolak 400, bukan 403
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.approval_reviewer_user_id', str(cross_company_reviewer.id))
            res_cross_cfg = self.url_open(
                f'/api/v1/vendor-bills/{bill_id}/status',
                data=json.dumps({'reason': 'Cek reviewer lintas company'}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_cross_cfg.status_code, 400)

            # Konfigurasi menunjuk reviewer manusia sah harus menugaskan activity ke reviewer tersebut
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.approval_reviewer_user_id', str(human_reviewer.id))
            res_human_cfg = self.url_open(
                f'/api/v1/vendor-bills/{bill_id}/status',
                data=json.dumps({'reason': 'Cek selisih harga'}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_human_cfg.status_code, 200)
            self.assertEqual(res_human_cfg.json().get('assigned_to_user_id'), human_reviewer.id)
        finally:
            self.env['ir.config_parameter'].sudo().set_param('ibns_smart_ops.approval_reviewer_user_id', False)

    def test_vendor_bill_clears_default_account_taxes(self):
        """Memverifikasi pajak default pada default_account_id jurnal pembelian tidak ikut terpasang pada draft vendor bill."""
        purchase_journal = self.env['account.journal'].search([
            ('type', '=', 'purchase'),
            ('company_id', '=', self.company_a.id),
        ], limit=1)
        self.assertTrue(purchase_journal)
        if not purchase_journal.default_account_id:
            expense_acc = self.env['account.account'].create({
                'name': 'Beban Uji Pajak Default',
                'code': f'519{uuid.uuid4().hex[:4]}',
                'account_type': 'expense',
                'company_ids': [(6, 0, [self.company_a.id])],
            })
            purchase_journal.default_account_id = expense_acc

        default_tax = self.env['account.tax'].create({
            'name': f'PPN Masukan Uji {uuid.uuid4().hex[:6]}',
            'amount': 11.0,
            'amount_type': 'percent',
            'type_tax_use': 'purchase',
            'company_id': self.company_a.id,
        })
        orig_tax_ids = purchase_journal.default_account_id.tax_ids.ids
        try:
            purchase_journal.default_account_id.write({'tax_ids': [(6, 0, [default_tax.id])]})
            res = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({
                    'vendor_name': self.vendor_a.name,
                    'invoice_number': f'INV-TAX-{uuid.uuid4().hex[:6]}',
                    'items': [{'description': 'Suku Cadang Tanpa Pajak Implisit', 'quantity': 2, 'unit_price': 250000}],
                }),
                headers=self._auth_headers(),
            )
            self.assertEqual(res.status_code, 201)
            payload = res.json()
            self.assertEqual(payload.get('amount_total'), 500000.0)
            bill = self.env['account.move'].browse(payload['vendor_bill_id'])
            self.assertEqual(bill.amount_total, 500000.0)
            self.assertEqual(bill.amount_tax, 0.0)
            self.assertFalse(bill.invoice_line_ids.mapped('tax_ids'))
        finally:
            purchase_journal.default_account_id.write({'tax_ids': [(6, 0, orig_tax_ids)]})

    def test_vendor_bill_requires_explicit_unit_price(self):
        """Memverifikasi key unit_price atau price_unit wajib eksplisit di setiap item (tidak diam-diam fallback ke 0.0),
        sedangkan nilai eksplisit 0 tetap diizinkan untuk item bonus/gratis."""
        missing_price_items = [
            [{'description': 'Kertas A4 Tanpa Harga', 'quantity': 2}],
            [{'description': 'Typo Key Price', 'quantity': 2, 'price': 50000}],
            [{'description': 'Typo CamelCase', 'quantity': 2, 'unitPrice': 50000}],
            [{'description': 'Null Unit Price', 'quantity': 2, 'unit_price': None}],
        ]
        for bad_items in missing_price_items:
            res = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({'vendor_name': self.vendor_a.name, 'items': bad_items}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res.status_code, 400, f"Item tanpa unit_price/price_unit {bad_items!r} harus ditolak 400")
            self.assertIn('unit_price', res.json().get('message', '').lower())

        # Nilai eksplisit 0 pada unit_price maupun price_unit tetap diterima (item bonus/gratis)
        for free_item in (
            {'description': 'Bonus Sample A', 'quantity': 1, 'unit_price': 0},
            {'description': 'Bonus Sample B', 'quantity': 2, 'price_unit': 0},
        ):
            res_free = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({'vendor_name': self.vendor_a.name, 'items': [free_item]}),
                headers=self._auth_headers(),
            )
            self.assertEqual(res_free.status_code, 201)
            self.assertEqual(res_free.json().get('amount_total'), 0.0)

        # Alias price_unit bernilai positif tetap berfungsi
        res_alias = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'items': [{'description': 'Item Alias Harga', 'quantity': 2, 'price_unit': 45000}],
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_alias.status_code, 201)
        self.assertEqual(res_alias.json().get('amount_total'), 90000.0)

    def test_vendor_bill_auto_create_vendor_race_prevented_by_advisory_lock(self):
        """Memverifikasi advisory lock vb_vendor:{company_id}:{vendor_name.lower()} + invalidate_all() + cek ulang
        _find_vendor_partner mencegah duplikasi res.partner saat auto_create_vendor=True dalam kondisi race."""
        race_vendor_name = f"PT Pemasok Konkuren {uuid.uuid4().hex[:6]}"
        existing_vendor = self.env['res.partner'].create({
            'name': race_vendor_name,
            'supplier_rank': 1,
            'company_id': self.company_a.id,
        })
        expected_lock_key = f"vb_vendor:{self.company_a.id}:{race_vendor_name.lower()}"

        orig_find = VendorBillApiController._find_vendor_partner
        orig_lock = VendorBillApiController._acquire_advisory_lock
        orig_invalidate = type(self.env).invalidate_all
        events = []
        find_calls = [0]

        def wrapped_find(ctrl, user_env, vname):
            find_calls[0] += 1
            if find_calls[0] == 1:
                events.append('find_1_miss')
                return user_env['res.partner'].browse()
            result = orig_find(ctrl, user_env, vname)
            events.append('find_2_hit' if result else 'find_2_miss')
            return result

        def wrapped_lock(ctrl, cr, lock_key):
            events.append(f'lock:{lock_key}')
            return orig_lock(ctrl, cr, lock_key)

        def wrapped_invalidate(env_self, *args, **kwargs):
            if events and events[-1] == f'lock:{expected_lock_key}':
                events.append('invalidate')
            return orig_invalidate(env_self, *args, **kwargs)

        with patch.object(VendorBillApiController, '_find_vendor_partner', side_effect=wrapped_find, autospec=True), \
             patch.object(VendorBillApiController, '_acquire_advisory_lock', side_effect=wrapped_lock, autospec=True), \
             patch.object(type(self.env), 'invalidate_all', side_effect=wrapped_invalidate, autospec=True):
            res = self.url_open(
                '/api/v1/vendor-bills/draft',
                data=json.dumps({
                    'vendor_name': race_vendor_name,
                    'auto_create_vendor': True,
                    'invoice_number': f'INV-RACE-{uuid.uuid4().hex[:6]}',
                    'items': [{'description': 'Pengadaan Konkuren', 'quantity': 1, 'unit_price': 125000}],
                }),
                headers=self._auth_headers(),
            )

        self.assertEqual(res.status_code, 201)
        self.assertEqual(events, ['find_1_miss', f'lock:{expected_lock_key}', 'invalidate', 'find_2_hit'])
        partner_count = self.env['res.partner'].search_count([
            ('name', '=ilike', race_vendor_name),
            ('company_id', '=', self.company_a.id),
        ])
        self.assertEqual(partner_count, 1, "Tidak boleh ada vendor duplikat saat race auto_create_vendor=True")
        bill = self.env['account.move'].browse(res.json()['vendor_bill_id'])
        self.assertEqual(bill.partner_id.id, existing_vendor.id)

    def test_vendor_bill_rejects_due_date_before_invoice_date(self):
        """Memverifikasi due_date < invoice_date ditolak HTTP 400, sedangkan due_date >= invoice_date diterima."""
        base_items = [{'description': 'Biaya Kirim', 'quantity': 1, 'unit_price': 100000}]

        # 1. Eksplisit due_date < invoice_date -> HTTP 400
        res_earlier = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_date': '2026-12-15',
                'due_date': '2026-12-10',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_earlier.status_code, 400)
        self.assertIn('due_date', res_earlier.json().get('message', '').lower())

        # 2. invoice_date dihilangkan (default hari ini) dengan due_date lampau -> HTTP 400
        res_past_due = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'due_date': '2020-01-01',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_past_due.status_code, 400)
        self.assertIn('due_date', res_past_due.json().get('message', '').lower())

        # 3. due_date == invoice_date (jatuh tempo di hari yang sama) -> HTTP 201
        res_equal = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_date': '2026-12-15',
                'due_date': '2026-12-15',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_equal.status_code, 201)

        # 4. due_date > invoice_date -> HTTP 201
        res_later = self.url_open(
            '/api/v1/vendor-bills/draft',
            data=json.dumps({
                'vendor_name': self.vendor_a.name,
                'invoice_date': '2026-12-15',
                'due_date': '2026-12-30',
                'items': base_items,
            }),
            headers=self._auth_headers(),
        )
        self.assertEqual(res_later.status_code, 201)

    def test_rate_guard_uses_monotonic_clock_immune_to_ntp_shift(self):
        """Memverifikasi Rate Guard memakai time.monotonic() (bukan time.time()) sehingga kebal terhadap pergeseran jam NTP."""
        mono_now = [1000.0]

        def _forbid_wall_clock():
            raise AssertionError("Rate Guard tidak boleh memanggil time.time()")

        fake_time = SimpleNamespace(
            monotonic=lambda: mono_now[0],
            time=_forbid_wall_clock,
        )
        orig_last_cleanup = sfa_api_module._rate_limit_last_cleanup
        _rate_limit_records.clear()
        sfa_api_module._rate_limit_last_cleanup = mono_now[0]
        try:
            with patch.object(sfa_api_module, 'time', fake_time), \
                 patch.object(sfa_api_module, 'RATE_LIMIT_MAX_REQUESTS', 2):
                # 1. Dua request pertama dalam jendela monotonic lolos (HTTP 200)
                for expected_remaining in ('1', '0'):
                    res_ok = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers())
                    self.assertEqual(res_ok.status_code, 200)
                    self.assertEqual(res_ok.headers.get('X-RateLimit-Remaining'), expected_remaining)

                # 2. Request ke-3 pada timestamp monotonic yang sama -> HTTP 429
                res_429 = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers())
                self.assertEqual(res_429.status_code, 429)
                self.assertEqual(res_429.headers.get('X-RateLimit-Remaining'), '0')

                # 3. Majukan monotonic +30s (masih dalam window 60s) -> tetap HTTP 429
                mono_now[0] += 30.0
                res_still_429 = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers())
                self.assertEqual(res_still_429.status_code, 429)

                # 4. Majukan monotonic melewati window 60s (+31s -> total +61s) -> kuota pulih (HTTP 200)
                mono_now[0] += 31.0
                res_recovered = self.url_open('/api/v1/sfa/outlets', headers=self._auth_headers())
                self.assertEqual(res_recovered.status_code, 200)
                self.assertEqual(res_recovered.headers.get('X-RateLimit-Remaining'), '1')
        finally:
            _rate_limit_records.clear()
            sfa_api_module._rate_limit_last_cleanup = orig_last_cleanup
