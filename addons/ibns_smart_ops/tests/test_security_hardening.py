# -*- coding: utf-8 -*-
import json
import os
import uuid
from collections import OrderedDict
from unittest.mock import patch

from odoo.tests import HttpCase, tagged
from odoo.tools import config as odoo_config, mute_logger
from odoo.addons.ibns_smart_ops.controllers import sfa_api as sfa_api_module
from odoo.addons.ibns_smart_ops.controllers.sfa_api import _rate_limit_records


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
