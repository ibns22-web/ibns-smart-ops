# IBNS Smart Logistics & SFA Engine (`ibns_smart_ops`)

🌐 **Bahasa:** [English](README.md) | Bahasa Indonesia

[![CI Test Suite](https://github.com/ibns22-web/ibns-smart-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/ibns22-web/ibns-smart-ops/actions/workflows/ci.yml)
[![Odoo Version](https://img.shields.io/badge/Odoo-18.0_Community-875A7B?style=for-the-badge&logo=odoo&logoColor=white)](https://www.odoo.com/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Security & RBAC](https://img.shields.io/badge/Security-RBAC_&_Rate_Guard-2ea44f?style=for-the-badge&logo=fastapi&logoColor=white)](#-arsitektur-keamanan--kontrol-akses-rbac)
[![License](https://img.shields.io/badge/License-LGPL--3-0052cc?style=for-the-badge)](LICENSE)

## 🎥 Technical Walkthrough & Automated Test Proof (35s)

[![Odoo 18 Backend Demo - ibns_smart_ops](https://img.youtube.com/vi/3zt5PyM0UMo/hqdefault.jpg)](https://youtu.be/3zt5PyM0UMo)

> ▶️ **[Tonton Video Demo Teknis (35 Detik)](https://youtu.be/3zt5PyM0UMo)** — *Eksekusi automated HttpCase Integration Tests (kini diperluas menjadi 42 test suites, `0 failed`), visualisasi OpenStreetMap tersemat, audit Geofencing Haversine, dan pembuatan faktur otomatis (`account.move`).*

---

> **Modul Backend TMS, Sales Force Automation (SFA) & Vendor Bill REST API untuk Odoo 18 Community.**  
> Dirancang untuk memfasilitasi operasi distribusi logistik, visualisasi peta OpenStreetMap tersemat, validasi radius Geofencing, audit rekonsiliasi pengiriman vs penagihan, integrasi dengan klien CLI pemrosesan faktur supplier *human-in-the-loop* **[odoo_reconcile](https://github.com/ibns22-web/odoo_reconcile)**, serta endpoint REST stateless yang aman dengan Rate Guard dan kontrol akses berbasis peran (RBAC).

---

## 📌 Ringkasan Masalah & Solusi

Operasional distribusi barang dan tim penjualan lapangan (*field sales*) kerap menghadapi beberapa kendala praktis pada implementasi ERP:
1. **Biaya Berlangganan API Peta**: Kebutuhan kuota platform peta berbayar membengkak untuk armada dengan ribuan titik outlet. Modul ini menyematkan *iframe* OpenStreetMap (OSM) langsung di formulir partner dengan tautan langsung ke navigasi Google Maps tanpa lisensi eksternal.
2. **Keterbatasan JSON-RPC untuk Mobile Client**: Meskipun endpoint eksternal `/jsonrpc` Odoo dapat dipanggil secara stateless, pemanggilannya mengharuskan payload wrapper RPC (`execute_kw`) yang mengekspos nama tabel dan method internal ORM (`res.partner`, `account.move`, `search_read`) ke aplikasi klien serta mengembalikan nilai kosong sebagai boolean `false`. REST API pada modul ini menyediakan kontrak HTTP/JSON standar industri (`GET`/`POST`, HTTP status code semantik `200`/`201`/`400`/`401`/`403`/`404`/`409`/`429`, dan sanitasi `null`) untuk konsumsi aplikasi mobile (Flutter, React Native, iOS, Android).
3. **Ketiadaan Validasi Kehadiran Fisik (Kecurangan Check-in)**: Salesman sering melakukan check-in fiktif dari rumah/luar rute. Modul ini menerapkan **Geofencing berbasis formula Haversine** untuk memverifikasi apakah koordinat check-in berada dalam radius outlet terdaftar.
4. **Resiko Faktur Ganda pada Jaringan Tidak Stabil**: Di area dengan sinyal lemah, pengiriman ulang (*retry*) request penagihan bisa membuat faktur berulang. Modul ini mengimplementasikan **Idempotency Guard** via header `X-Idempotency-Key`.
5. **Celah Keamanan Superuser (`.sudo()`)**: Modul ini menolak eksekusi `sudo()` bebas dan menjalankan setiap request dalam konteks akun pengguna Odoo riil (`request.env(user=user)`), membatasi hak akses via Record Rules (`ir.rule`).

---

## 🏗️ Fitur & Implementasi Kode Nyata

### 1. Visualisasi Peta OpenStreetMap (Bukan Leaflet JS)
Peta outlet diimplementasikan melalui komputasi HTML pada model `res.partner` ([partner_tms.py](addons/ibns_smart_ops/models/partner_tms.py)). Menggunakan iframe OpenStreetMap statis dengan bounding box mikro-derajat dan tautan navigasi instan ke Google Maps. *Catatan teknis: Modul ini tidak menggunakan library JavaScript Leaflet.js internal, melainkan iframe OSM standar yang ringan dan tanpa dependensi script pihak ketiga.*

### 2. Validasi Geofencing (Formula Haversine)
Pada saat sales/driver melakukan check-in kunjungan lapangan melalui `POST /api/v1/sfa/sync-visit`, sistem menerima `checkin_latitude` dan `checkin_longitude`. Fungsi `_calculate_haversine_distance()` menghitung jarak riil (dalam meter) antara titik check-in dengan koordinat outlet terdaftar:
- Jika jarak $\le$ radius outlet (`partner.geofence_radius_meters`, default 200m): check-in dinyatakan valid dan dicatat dengan badge hijau `Geofence Verified`.
- Jika jarak $>$ radius: check-in dicatat dengan badge peringatan merah `Geofence Mismatch` beserta jarak deviasinya pada chatter partner dan respon API.

### 3. Audit Otomatis Delivered vs Invoiced (`stock.picking`)
Model `stock.picking` ([tms_route.py](addons/ibns_smart_ops/models/tms_route.py)) dilengkapi dengan status komputasi `delivered_vs_invoiced_status` yang melacak sinkronisasi fisik vs akuntansi:
- `not_delivered`: Barang belum selesai dikirim dan belum ada faktur.
- `invoiced_pending_delivery`: Faktur penjualan telah terbit mendahului pengiriman barang.
- `delivered_pending_invoice`: Pengiriman barang telah selesai (`done` / `delivered`), namun faktur belum diterbitkan atau kuantitas tertagih belum lunas.
- `fully_reconciled`: Seluruh barang yang dikirim telah selesai ditagihkan melalui faktur yang terposting (`posted`).
- `no_sale_order`: Pengiriman keluar (outgoing) yang dibuat tanpa kaitan Sales Order (hanya berlaku pada operasi pengiriman barang keluar).

### 4. Rate Guard (Sliding Window In-Memory Limiter)
Mencegah scraping atau flooding request dari klien mobile yang bermasalah. Controller membatasi maksimal **60 request per menit** per IP klien. Jika ambang batas terlampaui, request ditolak dengan respon **HTTP 429 Too Many Requests** beserta header `Retry-After` dan `X-RateLimit-*`.

### 5. Idempotency Guard (Anti Duplikasi Faktur)
Endpoint pembuatan faktur `POST /api/v1/sfa/invoices` membaca header `X-Idempotency-Key` atau `Idempotency-Key`. Nilai ini disimpan pada field unik `sfa_idempotency_key` di model `account.move`. Jika terjadi pengiriman ulang request dengan key yang sama, server mengembalikan data faktur yang telah dibuat sebelumnya (**HTTP 200 OK**, `"idempotent_replay": true`) tanpa membuat tagihan baru di database.

### 6. Sanitasi Tipe Data JSON (`null` vs `false` & Koordinat Kosong)
Odoo ORM mengembalikan nilai `False` untuk field kosong dan `0.0` untuk field koordinat numerik yang belum diisi. Fungsi `_sanitize_record()` secara rekursif mengonversi nilai `False` serta koordinat kosong (`0.0`) menjadi `None` sehingga payload JSON menghasilkan `"street": null`, `"partner_latitude": null`, dan `"partner_longitude": null`. Hal ini mencegah salah tafsir titik koordinat ke Null Island (0°N, 0°E di Samudra Atlantik) serta mencegah error parsing tipe data pada klien mobile yang bertipe ketat (*strictly-typed*).

### 7. Stateless REST (`save_session=False`)
Semua endpoint didekorasi dengan `save_session=False`, memastikan Odoo tidak membuat file sesi di disk server atau mengirimkan header `Set-Cookie: session_id=...`.

---

## 📸 Tangkapan Layar & Verifikasi Antarmuka

### 1. Antarmuka Odoo & Respons REST API
| Visualisasi Peta Outlet & Geofence (Odoo Form) | Pengujian Endpoint REST API & JSON Payload |
|:---:|:---:|
| ![Tampilan Peta Outlet & Validasi Geofencing SFA](docs/screenshots/01-odoo-sfa-location.png) | ![Verifikasi REST API JSON & Geofencing Response](docs/screenshots/02-api-json-verification.png) |
| *Iframe OpenStreetMap tersemat dengan koordinat GPS, radius geofence, dan integrasi Google Maps* | *Verifikasi eksekusi REST API SFA, respon JSON geofence verified, dan atribusi pengguna* |

### 2. Hasil Eksekusi Automated Test Suite (42 Tests Pass)
![Hasil Eksekusi 42 Integration Tests Odoo 18](docs/screenshots/03-test-suite-32-passing.png)
*Eksekusi seluruh 42 integration test suite (HttpCase) di lingkungan Odoo 18: 0 failed, 0 errors (100% lulus, diperluas dari 32 menjadi 42 test suites).*

---

## 🛡️ Arsitektur Keamanan & Kontrol Akses (RBAC)

```
┌─────────────────────────────────────────────────────────────┐
│                 Mobile / SFA External Client                │
└──────────────┬───────────────────────────────▲──────────────┘
               │ HTTPS + Bearer <api_key> /    │ JSON
               │ X-IBNS-KEY: <api_key>         │
               ▼                               │
┌──────────────────────────────────────────────┴──────────────┐
│                  SFA API Request Pipeline                   │
├─────────────────────────────────────────────────────────────┤
│  1. Rate Guard: Sliding Window (Maks 60 req/min)            │
│  2. JSON Sanitizer: Validasi sintaks ketat (Tolak Bad JSON) │
│  3. Token Resolver: Odoo Native API Keys (res.users.apikeys)│
│     atau Parameter Sistem terkonfigurasi (ir.config_param)  │
│  4. User Context: request.env(user=authenticated_user)      │
│  5. TANPA SUPERUSER BYPASS (.sudo() dieliminasi)            │
├─────────────────────────────────────────────────────────────┤
│                 Odoo 18 Security Framework                  │
├──────────────────────────────┬──────────────────────────────┤
│    ACLs (ir.model.access)    │     Record Rules (ir.rule)   │
│  • Group SFA User / Driver   │  • Driver: Assigned Pickings │
│    (Read/Write, No Unlink)   │  • Manager: Global Access    │
│  • Group SFA Manager (Admin) │  • Multi-Company Isolation   │
└──────────────────────────────┴──────────────────────────────┘
```

### Hak Akses Grup Pengguna
- **`ibns_smart_ops.group_sfa_user` (Driver / Sales Lapangan)**:
  - Dapat membaca data outlet dan partner dalam company (`perm_read = 1`), melihat rute pengiriman via `driver_id = user.id`, serta mencatat check-in (`POST /api/v1/sfa/sync-visit`) khusus pada outlet pelanggan terdaftar (`customer_rank > 0`). Validasi controller dan `ir.rule` (`rule_res_partner_sfa_user_write`) memblokir penulisan ke partner non-customer (`customer_rank = 0`).
  - **Dilarang menghapus data (`perm_unlink = 0`) dan dilarang membuat faktur** (ditolak dengan **HTTP 403 Forbidden**).
- **`ibns_smart_ops.group_sfa_api_service` (Akun Layanan Teknis `user_sfa_api_service`)**:
  - Grup *least-privilege* yang mewarisi `group_sfa_user` dengan izin baca/buat/ubah seperlunya dan **tanpa izin hapus (`perm_unlink = 0`** pada `res.partner`, `stock.picking`, `stock.move`, `stock.picking.type`, `stock.location`, serta `account.move`).
  - Melayani endpoint `GET /api/v1/sfa/outlets`, `POST /api/v1/sfa/sync-visit`, `POST /api/v1/vendor-bills/draft`, dan `POST/PATCH /api/v1/vendor-bills/<id>/status`. Karena inti Odoo (`account.move._post()`) mewajibkan `account.group_account_invoice` (yang membawa `perm_unlink = 1` pada `account.move`), endpoint `POST /api/v1/sfa/invoices` memerlukan pengguna yang memiliki `account.group_account_invoice` (seperti `group_sfa_manager` atau user akuntansi/billing).
- **`ibns_smart_ops.group_sfa_manager` (Manajer Operasional & Logistik)**:
  - Mewarisi `group_sfa_user`, `stock.group_stock_user`, dan `account.group_account_invoice` untuk penjadwalan rute, pembuatan faktur (`POST /api/v1/sfa/invoices`), dan konfigurasi sistem modul.

### Audit Trail (Atribusi Pengguna Riil)
Setiap check-in dan pembuatan invoice tercatat atas nama pengguna Odoo (`res.users`) yang memiliki API key tersebut, menghasilkan jejak audit yang dapat dipertanggungjawabkan pada chatter mail Odoo.

---

## 📡 API Reference

### Header Autentikasi & Idempotency
Semua endpoint SFA mendukung dua varian header autentikasi:

```http
Authorization: Bearer <YOUR_SFA_API_KEY>
```
*atau*
```http
X-IBNS-KEY: <YOUR_SFA_API_KEY>
```

#### Header Preferensi Perusahaan (`X-Company-Id`)
Header `X-Company-Id` bersifat **opsional** untuk mendukung operasional multi-perusahaan (*multi-company environment*):
```http
X-Company-Id: <COMPANY_ID>
```
- **Fungsi**: Menentukan perusahaan aktif (*active company*) saat user memiliki akses ke lebih dari satu perusahaan di Odoo (`user.company_ids`).
- **Validasi**: Wajib berupa integer positif. Nilai non-angka, desimal, atau $\le 0$ ditolak dengan **HTTP 400 Bad Request** (`"Invalid X-Company-Id header: must be a positive integer"`).
- **Isolasi Keamanan**: Jika company ID yang dikirim tidak terdaftar di database atau tidak termasuk dalam hak akses pengguna (`user.company_ids`), request ditolak dengan **HTTP 403 Forbidden** (`"Forbidden: You do not have access to the requested company"`).
- **Default**: Jika tidak disertakan, sistem secara otomatis menggunakan `user.company_id` atau perusahaan pertama pada `user.company_ids`.

#### Sifat Header Idempotency (`X-Idempotency-Key`)
Header `X-Idempotency-Key` bersifat **opsional namun sangat disarankan** (*recommended for safe mutations*) untuk endpoint mutasi data seperti faktur (`POST /api/v1/sfa/invoices`):
```http
X-Idempotency-Key: <UNIQUE_CLIENT_UUID>
Content-Type: application/json
```
*(Sistem juga mendukung pembacaan dari header `Idempotency-Key` atau properti payload JSON `idempotency_key`).*

- **Jika Disertakan**: Sistem mengikat UUID unik ke record faktur di PostgreSQL (`sfa_idempotency_key`, `UNIQUE`). Jika terjadi gangguan koneksi / timeout jaringan dan klien mengirim ulang request (*retry*), sistem tidak membuat faktur ganda, melainkan mengembalikan data faktur yang telah dibuat sebelumnya dengan **HTTP 200 OK** dan flag `"idempotent_replay": true`.
- **Jika Tidak Disertakan**: Request tetap diproses secara normal untuk membuat faktur baru (**HTTP 201 Created**) dengan `sfa_idempotency_key = null`, namun klien tidak mendapatkan garansi proteksi anti-duplikasi saat terjadi *network retry*.

---

### 1. GET `/api/v1/sfa/outlets`
Mengambil daftar outlet aktif beserta koordinat GPS, batas radius geofence, dan zona logistik dengan dukungan pagination.

#### Parameter Query (Opsional)
- `limit` *(integer)*: Jumlah data per halaman (default: `50`, maks: `200`).
- `offset` *(integer)*: Indeks awal data (default: `0`).
- `page` *(integer)*: Nomor halaman berbasis 1 (misal `page=2` dengan `limit=50` otomatis menghitung `offset=50`).
- `outlet_zone` *(string)*: Filter berdasarkan zona distribusi (`north`, `south`, `east`, `west`).

#### Request Contoh (cURL via X-IBNS-KEY)
```bash
curl -X GET "http://localhost:8069/api/v1/sfa/outlets?limit=50&page=1" \
     -H "X-IBNS-KEY: <YOUR_SFA_API_KEY>"
```

#### Respon Sukses (200 OK)
```json
{
  "status": "success",
  "authenticated_user": "Budi Santoso",
  "total": 1,
  "count": 1,
  "limit": 50,
  "offset": 0,
  "page": 1,
  "outlets": [
    {
      "id": 7,
      "name": "Apex Fleet Logistics Center",
      "street": "Kawasan Industri MM2100 Blok C-12",
      "city": "Bekasi",
      "partner_latitude": -6.2088000,
      "partner_longitude": 106.8456000,
      "geofence_radius_meters": 200.0,
      "outlet_zone": "east"
    }
  ]
}
```

---

### 2. POST `/api/v1/sfa/sync-visit`
Mencatat check-in kunjungan lapangan sales/driver dengan validasi radius Geofencing.

#### Request Contoh (cURL)
```bash
curl -X POST "http://localhost:8069/api/v1/sfa/sync-visit" \
     -H "Content-Type: application/json" \
     -H "X-IBNS-KEY: <YOUR_SFA_API_KEY>" \
     -d '{
       "outlet_id": 7,
       "checkin_latitude": -6.208820,
       "checkin_longitude": 106.845615,
       "notes": "Pengecekan display rak toko dan konfirmasi pesanan repeat order."
     }'
```

#### Respon Sukses (200 OK - Di Dalam Geofence)
```json
{
  "status": "success",
  "message": "Visit logged to chatter",
  "outlet_id": 7,
  "logged_by": "Budi Santoso",
  "geofence": {
    "verified": true,
    "distance_meters": 2.7,
    "allowed_radius_meters": 200.0,
    "checkin_coordinates": [-6.208820, 106.845615]
  }
}
```

---

### 3. POST `/api/v1/sfa/invoices`
Membuat dan memposting faktur penjualan pelanggan (`account.move`, `move_type='out_invoice'`) secara atomik. Dilindungi Idempotency Guard (via header `X-Idempotency-Key` atau payload `idempotency_key`) dan validasi ketat multi-company.

Mendukung **2 Mode Operasi**:
1. **Mode Sales Order (`sale_order_id`)**: Otomatis membuat faktur multi-baris produk dari pesanan penjualan (`sale_order._create_invoices()`), mengikat nomor referensi order, dan secara otomatis memperbarui status rekonsiliasi pengiriman (`delivered_vs_invoiced_status`) pada delivery order (`stock.picking`) terkait menjadi **`fully_reconciled`**.
2. **Mode Ringkas Ad-hoc (`amount` & `description`)**: Untuk pencatatan penagihan instan/pelunasan lapangan tanpa order penjualan khusus.

#### Spesifikasi Parameter Payload (JSON Body)
- `partner_id` *(integer, wajib)*: ID pelanggan Odoo (`res.partner`). Tipe boolean ditolak (HTTP 400).
- `sale_order_id` *(integer, opsional)*: ID Sales Order Odoo (`sale.order`). Tipe boolean ditolak (HTTP 400). Wajib merupakan order milik `partner_id` terkait.
- `amount` *(float, wajib jika `sale_order_id` tidak dikirim)*: Nominal tagihan bersih. Wajib berupa angka finite pada rentang $0 < \text{amount} \le 1\text{e}12$. Nilai `NaN`, `inf`, `-inf`, boolean, $\le 0$, nilai $> 1\text{e}12$, serta input penyebab `OverflowError` (mis. `1e308`) ditolak dengan **HTTP 400**. Jika `sale_order_id` diisi, `amount` bersifat opsional karena total dihitung dari baris pesanan penjualan.
- `description` *(string, opsional)*: Deskripsi baris tagihan pada mode ringkas (default: `"SFA Field Invoice"`).
- `idempotency_key` *(string, opsional)*: Alternatif penyertaan kunci idempotensi via body JSON jika klien tidak dapat mengirim custom header HTTP.

#### Contoh Request A - Berdasarkan Sales Order (Auto-Reconcile Picking)
```bash
curl -X POST "http://localhost:8069/api/v1/sfa/invoices" \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer <YOUR_SFA_API_KEY>" \
     -H "X-Idempotency-Key: sfa_so_invoice_uuid_9921" \
     -d '{
       "partner_id": 7,
       "sale_order_id": 42
     }'
```

#### Contoh Request B - Nominal Ringkas Ad-hoc Lapangan
```bash
curl -X POST "http://localhost:8069/api/v1/sfa/invoices" \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer <YOUR_SFA_API_KEY>" \
     -H "X-Idempotency-Key: sfa_batch_4412_uuid" \
     -d '{
       "partner_id": 7,
       "amount": 250000.0,
       "description": "Pelunasan Pengiriman SFA Batch 1"
     }'
```

#### Respon Sukses (201 Created - Faktur Baru Berhasil Diposting)
```json
{
  "status": "success",
  "invoice_id": 14,
  "invoice_name": "INV/2026/00014",
  "amount_total": 250000.0,
  "state": "posted",
  "created_by": "Manajer Logistik",
  "idempotent_replay": false
}
```

#### Respon Sukses (200 OK - Idempotent Replay)
Jika header `X-Idempotency-Key` yang sama dikirim ulang:
```json
{
  "status": "success",
  "invoice_id": 14,
  "invoice_name": "INV/2026/00014",
  "amount_total": 250000.0,
  "state": "posted",
  "created_by": "Manajer Logistik",
  "idempotent_replay": true
}
```

#### Respon Kesalahan Standar
- **400 Bad Request (Header Perusahaan Tidak Valid)**:
  `{"status": "error", "message": "Invalid X-Company-Id header: must be a positive integer"}` *(divalidasi di test_33)*
- **400 Bad Request (Angka Tidak Finite: NaN / Infinity / $\le$ 0)**:
  `{"status": "error", "message": "amount must be a finite number greater than zero"}`
- **400 Bad Request (Validasi Input / Relasi Gagal)**:
  `{"status": "error", "message": "Sale order does not belong to the specified partner"}` atau `{"status": "error", "message": "Malformed JSON in request body"}`
- **401 Unauthorized (Token Absen atau Tidak Valid)**:
  `{"status": "error", "message": "Unauthorized: Invalid or inactive API key"}`
- **403 Forbidden (Bukan Anggota Grup SFA)**:
  `{"status": "error", "message": "Forbidden: User does not have SFA API access"}` *(divalidasi di test_36)*
- **403 Forbidden (Pelanggaran Hak Akses Perusahaan)**:
  `{"status": "error", "message": "Forbidden: You do not have access to the requested company"}` *(divalidasi di test_33)*
- **403 Forbidden (Pelanggaran Hak Akses RBAC)**:
  `{"status": "error", "message": "Forbidden: Insufficient permissions to create or post invoices"}`
- **404 Not Found (Resource / Outlet Tidak Ditemukan atau Non-Aktif/Arsip)**:
  `{"status": "error", "message": "Outlet not found or archived"}` *(divalidasi di test_08 & test_28)*
- **409 Conflict (Parameter Request Idempotency Tidak Cocok)**:
  `{"status": "error", "message": "Idempotency key already used with different request parameters"}` *(divalidasi di test_35)*
- **409 Conflict (Tabrakan Kunci Idempotensi Lintas Perusahaan / Database Constraint Violation)**:
  `{"status": "error", "message": "Idempotency key collision or database constraint violated"}` *(divalidasi di test_26)*
- **429 Too Many Requests (Rate Guard Terlampaui)**:
  `{"status": "error", "message": "Too Many Requests: Rate limit of 60 req/min exceeded. Retry after 45s."}`
- **500 Internal Server Error (Masked Safe Response)**:
  `{"status": "error", "message": "Internal server error"}`

---

## 🤝 Vendor Bill REST API & Integrasi Rekonsiliasi Otomatis

Selain alur distribusi logistik dan SFA, `ibns_smart_ops` berperan sebagai backend ERP Odoo 18 untuk klien otomasi CLI **[odoo_reconcile](https://github.com/ibns22-web/odoo_reconcile)** guna memproses faktur supplier secara aman dengan mekanisme **human-in-the-loop** melalui [vendor_bill_api.py](addons/ibns_smart_ops/controllers/vendor_bill_api.py).

### Arsitektur Human-in-the-Loop

```
┌─────────────────────────────────────┐
│   odoo_reconcile (Klien CLI)        │  Mengekstrak & merekonsiliasi faktur supplier
└──────────────┬──────────────────────┘
               │ HTTPS + Authorization: Bearer <YOUR_SFA_API_KEY>
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  VendorBillApiController (mewarisi SfaApiController)                    │
│  • Rate Guard (60 req/menit + header X-RateLimit-*)                     │
│  • Autentikasi Token & RBAC (request.env(user=user), tanpa .sudo())     │
│  • Validasi Ketat Skema JSON & Angka Finite                             │
│  • Eksplisit user_env.cr.rollback() saat terjadi error                  │
└──────┬───────────────────────────────────────────────────┬──────────────┘
       │ POST /api/v1/vendor-bills/draft                   │ POST | PATCH /api/v1/vendor-bills/<id>/status
       ▼                                                   ▼
┌─────────────────────────────────────┐   ┌───────────────────────────────┐
│ account.move (move_type='in_invoice')│   │ Chatter & Eskalasi Keuangan   │
│ • Dibuat dalam status DRAFT saja    │   │ • Catatan [NEED_HUMAN_APPROVAL]│
│ • Tanpa action_post() otomatis      │   │ • Aktivitas mail.mail_activity│
│ • Catatan audit dikirim ke chatter  │   │   _data_todo untuk reviewer   │
└─────────────────────────────────────┘   └───────────────────────────────┘
```

1. **Keamanan Akuntansi Draft-First**: Faktur supplier yang diekstrak oleh `odoo_reconcile` selalu dibuat berstatus **Draft** (`state='draft'`, tanpa memanggil `action_post()`), memastikan tidak ada utang yang belum terverifikasi langsung masuk ke buku besar akuntansi.
2. **Eskalasi Selisih Data**: Ketika `odoo_reconcile` mendeteksi selisih nominal, item, atau kesesuaian Purchase Order, sistem menandai draft bill melalui endpoint status untuk mencatat peringatan `[NEED_HUMAN_APPROVAL]` di *chatter* dan menjadwalkan aktivitas tindak lanjut (`mail.mail_activity_data_todo`) bagi tim keuangan.

---

### 4. POST `/api/v1/vendor-bills/draft`

Membuat Draft Vendor Bill (`account.move`, `move_type='in_invoice'`) dalam status **Draft** tanpa *auto-posting* (`action_post` sengaja tidak dipanggil), sekaligus mencatat log audit otomatis (`message_post`) pada *chatter* dokumen.

#### Header
- `Authorization: Bearer <YOUR_SFA_API_KEY>` *(wajib; juga mendukung `X-IBNS-KEY` maupun Odoo Native API Key per pengguna)*
- `Content-Type: application/json` *(wajib)*
- `Idempotency-Key: <UNIQUE_UUID>` atau `X-Idempotency-Key: <UNIQUE_UUID>` *(opsional; juga didukung melalui properti `idempotency_key` pada body JSON)*
- `X-Company-Id: <COMPANY_ID>` *(opsional; pemilih konteks multi-perusahaan)*

#### Spesifikasi Payload Request (JSON Body)
- `vendor_name` *(string, wajib; alias `supplier`)*: Nama supplier. Dicari secara *exact case-insensitive* (`=ilike`, dengan escape karakter wildcard `\`, `%`, `_`) pada `res.partner` yang memiliki `supplier_rank > 0` dalam cakupan `[False, user_env.company.id]` (memprioritaskan partner milik company aktif). Partner customer murni (`supplier_rank = 0`) tidak akan terpilih.
- `auto_create_vendor` *(boolean, opsional; default `false`)*: Harus diisi `true` secara eksplisit untuk membuat partner supplier baru (`supplier_rank = 1`, terikat ke `user_env.company.id`) apabila belum ditemukan; jika `false`, ketidakhadiran supplier ditolak **HTTP 400**.
- `invoice_number` *(string, opsional)*: Nomor referensi faktur supplier yang disimpan pada `account.move.ref`.
- `invoice_date` *(string `YYYY-MM-DD`, opsional)*: Tanggal faktur yang divalidasi ketat dengan `^\d{4}-\d{2}-\d{2}$` dan `fields.Date.from_string()`. Jika dikosongkan, otomatis menggunakan tanggal konteks hari ini.
- `due_date` *(string `YYYY-MM-DD`, opsional)*: Tanggal jatuh tempo pembayaran (`invoice_date_due`) yang divalidasi ketat dengan `^\d{4}-\d{2}-\d{2}$` dan `fields.Date.from_string()`.
- `items` *(array of objects, wajib; alias `lines`, 1–500 item)*: Daftar baris item faktur:
  - `description` *(string, opsional; alias `name`, default `"Item Supplier"`, maks. 500 karakter)*
  - `quantity` *(number, opsional; default `1.0`, finite, $0 < \text{quantity} \le 1\text{e}9$, boolean ditolak)*
  - `unit_price` *(number, opsional; alias `price_unit`, default `0.0`, finite, $0 \le \text{unit\_price} \le 1\text{e}12$, boolean ditolak; subtotal baris dan total bill juga wajib $\le 1\text{e}12$)*
- **Fingerprint Idempotency (`sfa_idempotency_hash`)**: Bila `Idempotency-Key` / `X-Idempotency-Key` dikirim, hash SHA-256 kanonik atas parameter input (termasuk ada/tidaknya `invoice_date` dan `due_date`) disimpan di `account.move.sfa_idempotency_hash`. Retry sah tanpa tanggal tetap mengembalikan **HTTP 200** (`idempotent_replay: true`) walau Odoo mengisi default date/payment term, sedangkan perbedaan parameter (termasuk menambah atau menghilangkan `invoice_date` / `due_date` pada replay) ditolak **HTTP 409 Conflict**.

#### Contoh Request (cURL)
```bash
curl -X POST "http://localhost:8069/api/v1/vendor-bills/draft" \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer <YOUR_SFA_API_KEY>" \
     -H "Idempotency-Key: reconcile_bill_2026_0081" \
     -d '{
       "vendor_name": "PT Sumber Logistik Nusantara",
       "invoice_number": "INV-SUP-2026-0081",
       "invoice_date": "2026-11-30",
       "due_date": "2026-12-30",
       "items": [
         {
           "description": "Fleet Maintenance & Spare Parts",
           "quantity": 2,
           "unit_price": 750000.0
         }
       ]
     }'
```

#### Contoh Response Sukses (`201 Created`)
```json
{
  "status": "success",
  "vendor_bill_id": 101,
  "bill_name": "/",
  "amount_total": 1500000.0,
  "state": "draft",
  "idempotent_replay": false
}
```

#### Contoh Response Idempotent Replay (`200 OK`)
Apabila `Idempotency-Key` / `X-Idempotency-Key` yang sama dikirim ulang untuk `in_invoice` dan perusahaan yang sama:
```json
{
  "status": "success",
  "vendor_bill_id": 101,
  "bill_name": "/",
  "amount_total": 1500000.0,
  "state": "draft",
  "idempotent_replay": true
}
```

---

### 5. POST / PATCH `/api/v1/vendor-bills/<int:bill_id>/status`

Mengeskalasi Draft Vendor Bill yang masih berstatus **draft** untuk ditinjau manual oleh tim keuangan dengan mencatat `[NEED_HUMAN_APPROVAL]` pada *chatter* (`message_post`) dan menjadwalkan aktivitas To-Do (`mail.mail_activity_data_todo`) kepada reviewer manusia yang valid.

- **Konkurensi & Idempotency Retry**: Dilindungi lock transaksi PostgreSQL `pg_advisory_xact_lock` berbasis `bill_id`. Jika sudah ada aktivitas terbuka dengan awalan `NEED_HUMAN_APPROVAL`, pemanggilan ulang mengembalikan **HTTP 200 OK** dengan `"idempotent_replay": true` tanpa menggandakan aktivitas maupun pesan chatter.
- **Penentuan Reviewer Manusia**: Membaca parameter global `ibns_smart_ops.approval_reviewer_user_id`; jika kosong, memilih user internal aktif di `ibns_smart_ops.group_sfa_manager` atau `account.group_account_manager` yang memiliki akses ke company bill terkait serta selalu mengecualikan `user_sfa_api_service`. Menolak bersih (**HTTP 400**) jika tidak ada reviewer manusia yang valid atau konfigurasi menunjuk user tidak sah/lintas company.

#### Header
- `Authorization: Bearer <YOUR_SFA_API_KEY>` *(wajib; juga mendukung `X-IBNS-KEY`)*
- `Content-Type: application/json` *(wajib)*

#### Spesifikasi Payload Request (JSON Body)
- `reason` *(string, opsional; maks. 2000 karakter)*: Penjelasan selisih atau alasan penahanan yang ditampilkan pada *chatter* dan catatan aktivitas To-Do (di-escape terhadap HTML via `markupsafe.escape()`). Nilai default: `"Selisih data terdeteksi oleh AI Reconciler"` jika dikosongkan.

#### Contoh Request (cURL)
```bash
curl -X PATCH "http://localhost:8069/api/v1/vendor-bills/101/status" \
     -H "Content-Type: application/json" \
     -H "Authorization: Bearer <YOUR_SFA_API_KEY>" \
     -d '{
       "reason": "Selisih total antara PDF supplier OCR (1.550.000) dan Purchase Order (1.500.000)."
     }'
```

#### Contoh Response Sukses (`200 OK`)
```json
{
  "status": "success",
  "vendor_bill_id": 101,
  "approval_status": "NEED_HUMAN_APPROVAL",
  "idempotent_replay": false,
  "assigned_to_user_id": 2
}
```

---

### Production Hardening & Pemetaan Kode Status HTTP

`VendorBillApiController` mewarisi `SfaApiController` dan menerapkan pengamanan standar produksi pada kedua endpoint:
- **In-Memory Rate Limiting**: Pembatas *sliding window* (**60 request/menit** per IP klien, mendukung reverse proxy saat `proxy_mode = True`) yang menyisipkan header `X-RateLimit-Limit` dan `X-RateLimit-Remaining` pada setiap respons (serta `Retry-After` pada `429`).
- **Database Transaction Rollback**: Setiap blok penangkap error (`AccessError`, `UserError`, `ValidationError`, `ValueError`, `TypeError`, `psycopg2.IntegrityError`, dan `Exception` tak terduga) selalu mengeksekusi `user_env.cr.rollback()` sebelum mengembalikan JSON error, mencegah penulisan parsial atau transaksi PostgreSQL menggantung.
- **Validasi Skema & Isolasi Eksepsi**: Menolak JSON tidak valid, format tanggal selain `YYYY-MM-DD`, koersi tipe boolean sebagai angka, serta float non-finite (`NaN`/`Infinity`); melakukan *HTML-escape* pada teks `reason`; serta menyamarkan detail internal ORM pada `AccessError` (`403`) dan error sistem (`500`).
- **Pemetaan Kode Status HTTP Terstandar**:

| Kode Status HTTP | Kondisi |
|---|---|
| `200 OK` | *Idempotent replay* pada pembuatan draft (`idempotent_replay: true`) atau eskalasi `[NEED_HUMAN_APPROVAL]` berhasil |
| `201 Created` | Draft Vendor Bill (`in_invoice`) baru berhasil dibuat |
| `400 Bad Request` | JSON rusak, `vendor_name` kosong, format tanggal/tipe/angka tidak finite, jurnal pembelian tidak ditemukan, atau `UserError` / `ValidationError` |
| `401 Unauthorized` | API key / Bearer token tidak ada, tidak valid, atau tidak aktif |
| `403 Forbidden` | `AccessError` (hak akses RBAC tidak mencukupi), pengguna di luar grup SFA, atau akses `X-Company-Id` tidak sah |
| `404 Not Found` | `bill_id` tidak ditemukan atau `account.move` bukan bertipe `in_invoice` |
| `409 Conflict` | Kunci idempotensi dipakai ulang pada tipe dokumen / perusahaan berbeda, atau pelanggaran constraint `psycopg2.IntegrityError` |
| `429 Too Many Requests` | Ambang batas Rate Guard (`60 req/menit`) terlampaui |
| `500 Internal Server Error` | Eksepsi tak terduga di server (transaksi di-rollback dan detail error disamarkan) |

---

## 🚀 Panduan Instalasi & Deployment

### 1. Salin Konfigurasi Lingkungan
Salin template konfigurasi rahasia ke file `.env` dan template konfigurasi Odoo ke `config/odoo.conf` (keduanya dilindungi oleh `.gitignore`; jangan pernah menyertakan kredensial asli ke repositori):
```bash
cp .env.example .env
cp config/odoo.conf.template config/odoo.conf
```
Atur variabel lingkungan utama pada `.env` berdasarkan `.env.example`:
```env
DB_USER=odoo
DB_PASSWORD=change_this_to_a_strong_database_password
DB_NAME=odoo
SFA_API_SECRET_KEY=<YOUR_SFA_API_KEY>
```
- **Database**: Sesuaikan parameter database (`DB_USER`, `DB_PASSWORD`, `DB_NAME=odoo`) pada `.env`.
- **API Integration Key (`SFA_API_SECRET_KEY`)**: Tetapkan token acak yang kuat pada `.env` untuk integrasi *headless* seperti `odoo_reconcile`, atau gunakan Odoo Native API Key per pengguna (lihat Langkah 5 di bawah).
- **Master Password**: Odoo membaca master password database secara langsung dari `config/odoo.conf` (parameter `admin_passwd`). File template telah menyediakan nilai default development `admin_passwd = admin_dev_password`. Ubah nilai ini langsung di `config/odoo.conf` sebelum digunakan di lingkungan produksi.
- **Reverse Proxy (`proxy_mode`)**: Template `config/odoo.conf.template` telah mengaktifkan `proxy_mode = True` secara bawaan agar middleware Werkzeug `ProxyFix` mengenali header `X-Forwarded-For` saat Odoo dideploy di belakang reverse proxy (Nginx, Traefik, atau Cloudflare), sehingga **Rate Guard** membatasi kuota per alamat IP asli klien secara presisi.

### 2. Jalankan Stack Docker
Jalankan stack container Odoo 18 (`ibns_smart_ops_web` pada `127.0.0.1:8069`) dan PostgreSQL 16 (`ibns_smart_ops_db`):
```bash
docker compose up -d
```
*Catatan: Container web distandarisasi dengan nama `ibns_smart_ops_web` pada `docker-compose.yml`, dan dapat diakses langsung menggunakan perintah `docker compose exec web ...`.*

### 3. Inisialisasi & Instalasi Modul `ibns_smart_ops`
Gunakan flag **`-i`** (*init/install*) saat menginstal modul pertama kali pada database baru (default nama database: `odoo`), dengan menyertakan flag `--http-port=8070` agar tidak bentrok (*Address already in use*) dengan proses utama Odoo di port 8069:
```bash
docker compose exec web /entrypoint.sh odoo -d odoo --http-port=8070 -i ibns_smart_ops --stop-after-init
docker compose restart web
```
*(Ganti `odoo` dengan nama database Odoo Anda jika menggunakan nilai `DB_NAME` lain pada `.env`).*

> **Penting tentang flag CLI Odoo:**
> - Gunakan **`-i ibns_smart_ops`** untuk **instalasi awal** modul baru. (Menggunakan flag `-u` pada modul yang belum terpasang tidak akan memicu instalasi).
> - Gunakan **`-u ibns_smart_ops`** hanya untuk **pembaruan kode** (*upgrade*) setelah modul sudah berhasil terpasang.

### 4. Akses Web Interface
Buka browser dan navigasikan ke:
```
http://localhost:8069
```

### 5. Konfigurasi & Penerbitan API Key Pertama Kali
Agar panggilan cURL pada bagian API Reference tidak ditolak dengan **HTTP 401 Unauthorized**, gunakan salah satu dari dua metode penerbitan API Key berikut:

#### Opsi A - Menerbitkan Odoo Native API Key (Pengguna Riil / Role-based — Sangat Disarankan)
Metode ini mengaitkan token secara langsung ke akun pengguna Odoo sehingga seluruh riwayat check-in dan pembuatan faktur tercatat atas nama pengguna tersebut (*audit trail*):
1. Buka `http://localhost:8069` dan login dengan akun pengguna (misal: user dengan grup `ibns_smart_ops.group_sfa_manager` atau Administrator).
2. Klik nama/avatar profil di pojok kanan atas, lalu pilih menu **Preferences** (atau **My Profile**).
3. Buka tab **Account Security**.
4. Pada baris **API Keys**, klik tombol **New API Key**.
5. Masukkan kata sandi akun untuk verifikasi, beri nama/deskripsi kunci (contoh: `SFA Mobile Production`), lalu klik **Generate Key**.
6. Salin kunci API yang ditampilkan (kunci hanya muncul satu kali). Gunakan kunci ini pada header:
   ```bash
   -H "Authorization: Bearer <API_KEY>"
   # atau
   -H "X-IBNS-KEY: <API_KEY>"
   ```

#### Opsi B - Menggunakan System Integration Secret Key (Machine-to-Machine)
Jika ingin mengintegrasikan sistem backend tanpa bergantung pada profil pengguna interaktif:
1. Cantumkan token rahasia pada file `.env` sebelum menjalankan container Docker:
   ```env
   SFA_API_SECRET_KEY=<YOUR_SECURE_RANDOM_TOKEN>
   ```
2. Atau atur nilai konfigurasi melalui backend Odoo pada menu **Settings ➔ Technical ➔ Parameters ➔ System Parameters** *(aktifkan Developer Mode terlebih dahulu)* dengan key `ibns_smart_ops.sfa_api_key`.
3. Panggilan API yang menggunakan token ini otomatis diatribusikan ke akun sistem teknis `user_sfa_api_service`.

---

## 🧪 Panduan Menjalankan Automated Test Suite

Modul ini (`18.0.1.0.1`) dilengkapi **65 post-install `HttpCase` test** (**71 test** total tercatat oleh test runner Odoo, `0 failed, 0 errors`) pada tiga file pengujian:
- [test_sfa_api.py](addons/ibns_smart_ops/tests/test_sfa_api.py) (42 test: endpoint SFA inti, autentikasi, RBAC, geofencing, idempotency, multi-company, rate guard)
- [test_security_hardening.py](addons/ibns_smart_ops/tests/test_security_hardening.py) (18 test: hardening proxy IP, LRU eviction, vendor bill hardening, SHA-256 date-aware idempotency, penugasan reviewer, least-privilege service account, batas angka ekstrem)
- [test_audit_poc.py](addons/ibns_smart_ops/tests/test_audit_poc.py) (5 test regresi PoC untuk check-in non-customer, lookup customer murni pada vendor bill, replay idempotency tanpa `invoice_date`, deduplikasi/penugasan `/status`, serta penolakan `1e300`/`1e308`)

### 1. Perintah Menjalankan Seluruh Test
Jalankan perintah berikut di terminal:
```bash
docker compose exec web /entrypoint.sh odoo -d odoo --http-port=8070 -i ibns_smart_ops --test-enable --stop-after-init --log-level=test
```

### 2. Perintah Menjalankan Khusus Test SFA API (Post-Install)
Untuk mengeksekusi suite API secara spesifik:
```bash
docker compose exec web /entrypoint.sh odoo -d odoo --http-port=8070 --test-tags=/ibns_smart_ops --test-enable --stop-after-init
```

### 3. Cakupan Pengujian yang Divalidasi
1. `test_01`: Penolakan request tanpa token pada seluruh endpoint (HTTP 401).
2. `test_02`: Penolakan token tidak valid, kedaluwarsa, maupun token berisi karakter non-ASCII/Unicode baik via Bearer maupun header `X-IBNS-KEY` dengan HTTP 401 (tanpa memicu HTTP 500).
3. `test_03`: Autentikasi sukses via custom header `X-IBNS-KEY` (HTTP 200).
4. `test_04`: Autentikasi sukses via standar header `Authorization: Bearer` (HTTP 200).
5. `test_05`: **Audit Faktur & Baris Jurnal**: Memverifikasi pembukuan berpasangan (*double-entry balance*), total debit == total kredit, baris piutang usaha (*receivable line*), dan baris pendapatan (*revenue line*).
6. `test_06`: **Input Rusak & Malformed JSON**: Penolakan sintaks JSON terpotong, non-objek JSON, format ID salah, dan partner tidak ditemukan (HTTP 400).
7. `test_07`: **Validasi Finite Number**: Penolakan `NaN`, `Infinity`, `-Infinity`, angka nol, dan angka negatif (HTTP 400).
8. `test_08`: **Validasi Input Check-in**: Validasi `outlet_id` hilang, salah format, atau 404 pada `/api/v1/sfa/sync-visit`.
9. `test_09`: **Haversine Geofencing & Chatter Markup**: Kalkulasi jarak GPS check-in (dalam geofence verified vs luar geofence alert) dan format HTML chatter.
10. `test_10`: **Batas Akses Akun Driver (RBAC)**: Driver diizinkan membaca outlet dan check-in, tetapi diblokir dengan HTTP 403 Forbidden saat membuat faktur.
11. `test_11`: **Isolasi Record Rules Driver & Sinkronisasi Kurir**: Memverifikasi isolasi Record Rule berbasis relasi kunci asing `driver_id = user.id` (`Many2one('res.users')`) di mana driver hanya dapat melihat pengiriman dan baris pergerakan barang (*stock moves*) miliknya sendiri, driver lain terfilter otomatis, manajer memiliki visibilitas global, serta otomatisasi sinkronisasi dan pengosongan `driver_name` saat pengalihan (*reassignment*) atau unassignment via ORM dan form UI onchange.
12. `test_12`: **Idempotency Replay**: Memverifikasi `X-Idempotency-Key` mencegah duplikasi faktur saat network retry (HTTP 200 replay).
13. `test_13`: **Sanitasi Field Kosong**: Memverifikasi nilai kosong Odoo diserialisasi sebagai `null` (bukan boolean `false`).
14. `test_14`: **Audit Delivered vs Invoiced**: Memverifikasi secara eksplisit kelima status `delivered_vs_invoiced_status` pada `stock.picking` (`no_sale_order`, `not_delivered`, `invoiced_pending_delivery`, `delivered_pending_invoice`, dan `fully_reconciled`) serta memastikan operasi penerimaan barang masuk (`incoming`) dikecualikan (`False`).
15. `test_15`: **Fallback Chatter Odoo 18**: Memverifikasi fallback `email_from` (`noreply@ibns.local`) saat user tidak memiliki email terkonfigurasi sehingga bebas dari `UserError`.
16. `test_16`: **Rate Guard In-Memory Cleanup**: Memverifikasi pembersihan timestamp kedaluwarsa (> 60 detik) untuk mencegah kebocoran memori (*memory leak*).
17. `test_17`: **Idempotency SQL Constraint**: Memverifikasi proteksi balapan (*race condition*) faktur ganda di level database PostgreSQL melalui `UNIQUE (sfa_idempotency_key)`.
18. `test_18`: **Pagination Endpoint Outlets**: Memverifikasi query parameter `limit` dan `offset` pada `GET /api/v1/sfa/outlets`.
19. `test_19`: **Fleksibilitas Zona Outlet**: Memverifikasi record partner baru tidak memaksakan zona bawaan tertentu (*unassigned* fleksibel).
20. `test_20`: **Rate Guard Throttling (HTTP 429)**: Memverifikasi penolakan request ke-61 dalam 60 detik per IP client serta kelengkapan header `Retry-After`.
21. `test_21`: **Konkurensi & Race Condition Idempotency**: Memverifikasi penanganan kondisi balapan (*race condition*) saat dua request konkuren tiba bersamaan; eksepsi `IntegrityError` ditangkap dengan aman untuk melakukan rollback dan mengembalikan respons HTTP 200 replay (bukan HTTP 500).
22. `test_22`: **Multi-Company & Allowed Companies**: Memverifikasi penanganan multi-perusahaan pada pembacaan outlet, pencatatan kunjungan (*check-in*), serta pembuatan faktur dengan `company_id` dan jurnal Perusahaan B yang sesuai tanpa kendala *Incompatible companies*.
23. `test_23`: **Penolakan Koersi Tipe Boolean**: Memverifikasi penolakan nilai boolean (`true`/`false`) pada field numerik (`outlet_id`, `partner_id`, `amount`) dengan HTTP 400 guna mencegah kerentanan koersi bawaan Python (`int(True) == 1`).
24. `test_24`: **Eksklusi Pajak Otomatis (Tax Exclusion)**: Memverifikasi baris faktur yang dibuat via API mengeksklusikan pajak otomatis akun pendapatan (`tax_ids: [(5, 0, 0)]`), menjamin `amount_total` faktur persis sesuai nominal yang dikirim klien tanpa inflasi pajak tak terduga.
25. `test_25`: **Validasi Ketat Koordinat Check-in**: Memverifikasi koordinat GPS tidak valid (string alfabet, `NaN`/`inf`, boolean, di luar rentang WGS84, atau parsial hanya latitude) ditolak dengan HTTP 400 alih-alih diabaikan secara diam-diam (*silent bypass*).
26. `test_26`: **Isolasi Idempotency RBAC & Multi-Company**: Memverifikasi eliminasi `.sudo()` pada pencarian idempotency; driver tanpa hak billing ditolak dengan HTTP 403 saat mencoba me-replay key faktur, dan tabrakan key lintas perusahaan mengembalikan HTTP 409 Conflict tanpa membocorkan data faktur entitas lain.
27. `test_27`: **Integritas Akun Jurnal Penjualan**: Memverifikasi pembuatan faktur mengikat langsung `default_account_id` dari jurnal penjualan tanpa melakukan pencarian manual `account.account`, mencegah *AccessError* dan menjamin penetapan akun pendapatan yang sah.
28. `test_28`: **Penolakan Kunjungan Outlet Non-Aktif/Arsip**: Memverifikasi endpoint check-in menolak pencatatan kunjungan ke outlet yang telah dinonaktifkan atau diarsipkan (`active=False`) dengan respons HTTP 404.
29. `test_29`: **Isolasi Hak Akses CRUD Partner**: Memverifikasi batasan ACL di mana driver dilarang membuat (*create*) atau menghapus (*unlink*) data partner (memicu *AccessError*), namun diizinkan memperbarui data operasional, sedangkan manajer memiliki hak penuh.
30. `test_30`: **Pencegahan Driver Name Spoofing**: Memverifikasi penguncian Record Rule pada relasi kunci asing `driver_id = user.id` (`Many2one('res.users')`); pengiriman dengan teks `driver_name` tanpa `driver_id` tidak dapat diklaim pengemudi, dan pengubahan nama profil pengguna tidak dapat membobol data tugas pengemudi lain.
31. `test_31`: **Verifikasi Flag noupdate Aturan Keamanan**: Memverifikasi seluruh `ir.rule` modul berstatus `noupdate=False` agar pembaruan modul (`-u`) selalu memperbarui aturan keamanan di database Odoo, sementara akun integrasi sistem tetap terlindungi (`noupdate=True`).
32. `test_32`: **Pembuatan Faktur via Sales Order & Rekonsiliasi Otomatis**: Memverifikasi pembuatan faktur penjualan via endpoint API menggunakan parameter opsional `sale_order_id` (termasuk validasi ketat tipe boolean, non-angka, ID tidak ditemukan, dan kaitan partner), pembuatan faktur otomatis via `sale_order._create_invoices()`, auto-post faktur dengan penyimpanan `sfa_idempotency_key`, serta otomatisasi pembaruan status `delivered_vs_invoiced_status` pada `stock.picking` menjadi `fully_reconciled`.
33. `test_33`: **Validasi Ketat Header X-Company-Id**: Memverifikasi validasi format header `X-Company-Id` pada `_get_user_env()`; format tidak valid (`"abc"`, `""`, `"-1"`, `"1.5"`, boolean) ditolak dengan HTTP 400 (`"Invalid X-Company-Id header: must be a positive integer"`), company ID tidak terdaftar atau di luar `user.company_ids` ditolak dengan HTTP 403 (`"Forbidden: You do not have access to the requested company"`), dan company ID valid milik pengguna diproses sukses (HTTP 200).
34. `test_34`: **Faktur Multi-Company via Sales Order & Shared Partner**: Memverifikasi pembuatan faktur berbasis `sale_order_id` pada lingkungan multi-perusahaan; pelanggan bersama (*shared partner*, `company_id=False`) dengan Sales Order milik Perusahaan B berhasil difakturkan dengan `company_id` dan jurnal Perusahaan B (HTTP 201), pengguna tanpa akses ke company milik SO ditolak dengan HTTP 403, dan SO yang menghasilkan split multiple invoices ditolak dengan HTTP 400.
35. `test_35`: **Idempotency Payload Mismatch & Masking AccessError**: Memverifikasi penggunaan ulang `X-Idempotency-Key` dengan parameter request berbeda (`amount` atau `partner_id` berbeda) ditolak dengan HTTP 409 Conflict (`"Idempotency key already used with different request parameters"`), sedangkan payload identik mengembalikan HTTP 200 replay; serta memverifikasi penyamaran (*masking*) respons HTTP 403 agar tidak membocorkan detail teknis ORM internal (`res.partner`, `sale.order`, `account.move`, `record rules`).
36. `test_36`: **Penolakan Kredensial Pengguna Non-SFA (HTTP 403)**: Memverifikasi otorisasi grup SFA pada `_authenticate_request()`; pengguna internal standar (hanya anggota `base.group_user`, bukan anggota grup SFA maupun `base.group_system`) dengan Native API Key valid ditolak dengan HTTP 403 (`"Forbidden: User does not have SFA API access"`) pada seluruh endpoint SFA tanpa membocorkan nama grup/modul internal, sedangkan driver dan administrator tetap lolos autentikasi (HTTP 200).
37. `test_37`: **Fallback Kunci Sistem ke Pengguna Layanan (Service User)**: Memverifikasi mekanisme fallback autentikasi system integration key saat konfigurasi `sfa_api_user_id` kosong/False; request otomatis dialihkan ke technical service user (`ibns_smart_ops.user_sfa_api_service`) secara aman dengan atribusi `"authenticated_user": "SFA API System Service"` (HTTP 200), serta penolakan bersih dengan HTTP 401 saat user service dinonaktifkan (`active=False`).
38. `test_38`: **Kalkulasi Haversine Titik Antipodal Bebas Domain Error**: Memverifikasi koreksi batas domain trigonometri formula Haversine (clamping `a = min(1.0, max(0.0, a))`) saat memproses pasangan koordinat GPS antipodal ekstrem (misal `12.345678, 98.765432` vs `-12.345678, -81.234568`) tanpa memicu `ValueError: math domain error`, menjamin endpoint check-in mengembalikan HTTP 200 dengan perhitungan jarak antipodal 20.015.086,8 meter.
39. `test_39`: **Penolakan Mismatch `X-Company-Id` Eksplisit (HTTP 400/403)**: Memverifikasi isolasi ketat multi-perusahaan pada `sync_visit_data` dan `create_invoice`; pengiriman header `X-Company-Id` yang bentrok dengan `partner.company_id` atau `sale_order.company_id` ditolak dengan HTTP 400 (atau HTTP 403 jika di luar `user.company_ids`) tanpa mengalihkan `target_company` secara diam-diam.
40. `test_40`: **Isolasi Ketat `get_outlets` Multi-Company**: Memverifikasi `GET /api/v1/sfa/outlets` memfilter outlet secara ketat ke `[False, user_env.company.id]` agar data antar-perusahaan dalam `user.company_ids` tidak tercampur baik dengan maupun tanpa header `X-Company-Id`.
41. `test_41`: **Autentikasi Bearer Token Case-Insensitive (RFC 6750)**: Memverifikasi `_authenticate_request()` menerima skema `Authorization: bearer <token>` dalam huruf kecil maupun campuran (HTTP 200) serta menolak header bearer kosong (HTTP 401).
42. `test_42`: **Rate Limiter Reverse-Proxy Aware & Isolasi Kuota Per IP**: Memverifikasi `_get_client_ip()` memisahkan kuota 60 req/menit per IP klien melalui `CF-Connecting-IP` dan hop pertama `X-Forwarded-For` saat `proxy_mode` aktif, menyertakan header `X-RateLimit-Limit` dan `X-RateLimit-Remaining` pada respons HTTP 200 maupun 429, serta fallback ke `remote_addr` saat `proxy_mode` nonaktif untuk mencegah spoofing header.

---

## ⚠️ Batasan Arsitektur & Ruang Lingkup (Known Limitations)

Berikut adalah batasan desain dan karakteristik arsitektur modul yang perlu diperhatikan secara jujur untuk deployment dan pengembangan lanjutan:
- **In-Memory Rate Guard pada Deployment Multi-Worker**: Penyimpanan sliding window dilakukan di memori proses Python lokal. Pada lingkungan produksi dengan `workers > 1` di `odoo.conf`, kuota dihitung per worker process; untuk klaster skala besar disarankan memadukannya dengan rate limiting di level reverse proxy (Nginx `limit_req_zone` / Cloudflare) atau Redis.
- **Relasi Kurir Berbasis Kunci Asing (`driver_id`)**: Penugasan kurir dan aturan Record Rule pada `stock.picking` serta `stock.move` telah menggunakan isolasi berbasis relasi kunci asing `driver_id = user.id` (`Many2one('res.users')`) guna mencegah eksploitasi manipulasi profil (*spoofing*), sedangkan field teks `driver_name` tetap dipertahankan dan disinkronkan secara otomatis demi menjaga kompatibilitas ke belakang (*backward compatibility*).
- **Fleksibilitas Pembuatan Faktur API**: Endpoint `POST /api/v1/sfa/invoices` mendukung dua alur: (1) pembuatan faktur multi-baris produk penuh secara otomatis via `sale_order_id` menggunakan engine bawaan Odoo `sale.order._create_invoices()` yang otomatis merekonsiliasi delivery picking, atau (2) faktur ringkas ad-hoc satu baris nominal (`amount` dan `description`) untuk penagihan kas langsung di lapangan (tanpa rincian multi-baris SKU produk per item).
- **Pratinjau Peta Statis via Iframe OpenStreetMap**: Menggunakan komputasi HTML iframe OSM standar agar bebas biaya lisensi API dan ringan, bukan komponen JS interaktif berbasis OWL (Odoo Web Library).

---

## 📂 Struktur Berkas Modul

```
addons/ibns_smart_ops/
├── __init__.py
├── __manifest__.py              # Metadata modul, dependensi, deklarasi security & view
├── controllers/
│   ├── __init__.py
│   ├── sfa_api.py               # REST API: Rate Guard, Geofencing, RBAC auth, Idempotency, Chatter, batas nominal
│   └── vendor_bill_api.py       # Vendor Bill REST API: Draft in_invoice, idempotency SHA-256, advisory lock & eskalasi reviewer manusia
├── migrations/
│   └── 18.0.1.0.1/
│       └── post-migrate.py      # Migrasi user_sfa_api_service ke grup least-privilege group_sfa_api_service
├── models/
│   ├── __init__.py
│   ├── partner_tms.py           # Inherit res.partner: GPS, radius geofence, OSM preview iframe
│   ├── tms_route.py             # Inherit stock.picking: status rute & audit Delivered vs Invoiced
│   ├── account_move.py          # Inherit account.move: sfa_idempotency_key (UNIQUE) & sfa_idempotency_hash (SHA-256)
│   └── res_config_settings.py   # Konfigurasi token, user API default, dan approval_reviewer_user_id
├── security/
│   ├── sfa_security.xml         # Security Groups (termasuk group_sfa_api_service), Record Rules (ir.rule), Technical User
│   └── ir.model.access.csv      # Hak akses ACL per grup (tanpa perm_unlink untuk driver & service account)
├── tests/
│   ├── __init__.py
│   ├── test_sfa_api.py          # 42 HttpCase test (Rate limit, Geofence, Idempotency, RBAC, Chatter)
│   ├── test_security_hardening.py # 18 HttpCase test (Hardening, idempotency tanggal SHA-256, least privilege, batas nominal)
│   └── test_audit_poc.py        # 5 HttpCase test regresi PoC
└── views/
    ├── account_move_views.xml   # Pewarisan form view account.move untuk menampilkan field sfa_idempotency_key di Info Akuntansi
    ├── delivery_route_views.xml # Form & list inherit stock.picking: Tab TMS & badge Delivered vs Invoiced
    ├── partner_tms_views.xml    # Form inherit res.partner: Tab TMS Geofence & widget peta OSM tersemat
    └── res_config_settings_views.xml # View konfigurasi pengaturan di Odoo Backend
```

---

## 👨‍💻 Kontributor & Lisensi

Dikembangkan oleh **IBNS Engineering**.  
Lisensi perangkat lunak: [LGPL-3](LICENSE).
