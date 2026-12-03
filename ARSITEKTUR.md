# ARSITEKTUR & Inventarisasi Rolepath — Kondisi Saat Ini

**Tanggal Inspeksi:** 20 Oktober 2026
**Basis:** branch `main`, commit `e5aded5` (`feat: admin dashboard kelola pengguna - daftar user & fitur role premium`)
**Remote:** https://github.com/Fauzan-Kagari/rolepath.git
**Sumber:** pembacaan langsung kode, `php artisan route:list`, `php artisan about`, `php artisan test`

---

## 1. Ringkasan Eksekutif

Rolepath adalah **monolith Laravel 13.12 + Blade + Tailwind CSS 4** (PHP 8.3.30). Bukan SPA: tidak ada `routes/api.php`, tidak ada React/Vue, dan seluruh JavaScript hidup sebagai `<script>` inline di dalam file Blade.

Status implementasi **sudah melampaui** yang tercatat di `task.md` (masih menandai Fase 2 "SEDANG DIKERJAKAN"), sementara admin CRUD, autentikasi Google, dan progress belajar sudah berjalan. Sebaliknya, beberapa fitur inti di `PRD.md` (sandbox + auto-grading, payment gateway, Talent Hub dinamis, sertifikat) **belum ada sama sekali**.

---

## 2. Cara Aplikasi Dijalankan

| Konteks | Perintah / Mekanisme | Catatan |
|---|---|---|
| Dev lokal | Laragon → `http://rolepath.test` | `.env`: `APP_URL=http://rolepath.test`, MySQL `127.0.0.1:3306` / `rolepath_db` |
| Dev paralel | `composer dev` | 4 proses via `concurrently`: `php artisan serve` + `queue:listen` + `pail` + `npm run dev` (`composer.json:44-47`) |
| Setup awal | `composer setup` | `composer install` → `key:generate` → `migrate --force` → `npm install` → `npm run build` (`composer.json:36-43`) |
| Build aset | `npm run build` (Vite 8 + `laravel-vite-plugin`) | Output `public/build/` — **17 file hasil build di-commit ke git** |
| Test | `composer test` → `php artisan test` | ⚠️ 1 dari 2 test gagal (lihat §9) |
| Produksi | Hostinger Business Hosting | **Webroot = root project, bukan `public/`** (lihat §7) |

**Driver aktif** (`php artisan about`): Database `mysql`, Cache `database`, Queue `database`, Session `file`, Mail `log`.

**Penggunaan aset frontend:**
- Layout hanya memanggil `@vite('resources/css/app.css')` (`resources/views/layouts/app.blade.php:7`).
- `resources/js/app.js` **tidak pernah dimuat** — isinya hanya komentar `//` (3 byte).
- Font via `bunny('Instrument Sans')` di `vite.config.js:11-15`.
- Gambar statis dari `public/images/` via `asset()`.

**Status kesehatan saat inspeksi:**
- ⚠️ **MySQL mati** — `127.0.0.1:3306` menolak koneksi. Semua route yang query database akan memunculkan 500.
- ⚠️ `php artisan migrate:status` gagal karena alasan yang sama.

---

## 3. Inventaris Aset Kode

| Kategori | Jumlah | Keterangan |
|---|---|---|
| Model Eloquent | 3 | `User`, `Course`, `Lesson` |
| Migration | 11 | 6 pembuatan tabel + 5 migrasi penambahan kolom |
| Controller | 4 | `AuthController`, `GoogleAuthController`, `AdminController`, `Controller` |
| Route file | 2 | `routes/web.php` (132 baris), `routes/console.php` |
| View Blade | 14 | 1 layout + 4 halaman admin |
| File JS nyata | 0 | Semua JS inline di Blade |
| Test | 2 | Hanya bawaan Laravel, tidak menguji fitur Rolepath |
| Provider | 1 | `AppServiceProvider` |

**Route yang pakai closure (bukan controller):** `/`, `/courses`, `/courses/{course}`, `/courses/{course}/lessons/{lesson}`, `/pricing`, `/about`, `/login`, `/register`, `/dashboard`, `/talent-hub` — semuanya di `routes/web.php`.

**JS inline yang hidup:**
- Menu mobile → `resources/views/layouts/app.blade.php:165`
- Sidebar materi + submit "Selesai" → `resources/views/lesson.blade.php:220`
- Block editor materi (admin) → `resources/views/admin/edit-lesson.blade.php:129`

**Kualitas/tooling:**
- `laravel/pint` terpasang di `require-dev`, tetapi **tidak ada `pint.json`** → konfigurasi formatting default, tidak ada perintah lint yang dijalankan.
- Tidak ada CI/workflow (tidak ada `.github/`).

---

## 4. Peta Routing (29 route)

```
PUBLIK (tanpa auth)
  GET  /                                    → welcome (4 course 'free' terbaru)      routes/web.php:6
  GET  /courses                             → katalog                                routes/web.php:11
  GET  /courses/{course}                    → detail + progress                      routes/web.php:41
  GET  /courses/{course}/lessons/{lesson}   → viewer materi                          routes/web.php:52
  GET  /pricing  |  /about  |  /login  |  /register                                  routes/web.php:16,20,24,28

AUTENTIKASI
  POST /register   → AuthController@storeRegister                                    routes/web.php:32
  POST /login      → AuthController@authenticate                                     routes/web.php:34
  GET  /logout     → AuthController@logout          ← pakai GET, bukan POST          routes/web.php:39
  GET  /auth/google            → GoogleAuthController@redirect                       routes/web.php:36
  GET  /auth/google/callback   → GoogleAuthController@callback                       routes/web.php:37

LOGIN WAJIB (middleware 'auth' saja — TANPA cek role)
  POST /courses/{c}/lessons/{l}/complete                                             routes/web.php:62
  GET  /dashboard                                                                     routes/web.php:68
  GET  /talent-hub          ← student tetap bisa membuka                              routes/web.php:111

ADMIN (middleware 'auth' + checkAdmin() manual di dalam tiap method)
  GET    /admin/dashboard                       → AdminController@index               routes/web.php:117
  POST   /admin/courses                         → storeCourse                        routes/web.php:118
  GET    /admin/courses/{course}/lessons        → manageLessons                      routes/web.php:120
  POST   /admin/courses/{course}/lessons        → storeLesson                        routes/web.php:121
  PUT    /admin/courses/{course}                → updateCourse                       routes/web.php:122
  DELETE /admin/courses/{course}                → destroyCourse                      routes/web.php:123
  GET    /admin/lessons/{id}/edit               → editLesson                         routes/web.php:126
  PUT    /admin/lessons/{id}                    → updateLesson                       routes/web.php:127
  DELETE /admin/lessons/{id}                    → deleteLesson                       routes/web.php:128
  PUT    /admin/users/{id}/role                 → updateUserRole                     routes/web.php:131

INFRASTRUKTUR
  GET|PUT storage/{path}   → default Laravel
  GET /up                  → health check (bootstrap/app.php:12)
```

**Otorisasi:** tidak ada `Gate`, `Policy`, maupun middleware role. Pengecekan berupa `Auth::user()->role !== 'admin'` yang diulang di setiap method `AdminController` (`app/Http/Controllers/AdminController.php:13-18` dan inline di method lain).

---

## 5. Skema Data & Relasi

```
courses 1 ──── * lessons * ──── * users
                    │
                    ├─ FK lessons.course_id → courses.id (onDelete cascade)
                    └─ lewat pivot lesson_user: unique(lesson_id, user_id) + completed_at

users      : role (default 'student'), google_id
courses    : category, access ('free' | 'premium')
lessons    : section_title, content (JSON array blocks), codepen_url, order_number
lesson_user: pivot pengerjaan + completed_at
```

**Migration yang terpasang:**
- `0001_01_01_000000` users, password_reset_tokens, sessions
- `0001_01_01_000001` cache, `0001_01_01_000002` jobs
- `2026_06_01_101015` tambah `role` ke users
- `2026_06_01_104327` create courses
- `2026_06_01_104335` create lessons
- `2026_06_01_150807` tambah `section_title` ke lessons
- `2026_06_02_000001` create lesson_user
- `2026_06_02_000002` tambah `category` + `access` ke courses
- ⚠️ `2026_06_09_092927` **dan** `2026_06_10_080111` — dua file `add_google_id_to_users_table` (duplikat)

**Tabel yang BELUM ada** (disebut di PRD): `career_paths`, `portfolios`, `certificates`, `subscriptions`, `payments`.

---

## 6. Alur Inti yang Berjalan

### 6.1 Alur konten (Admin → Siswa)
1. Admin membuat Course (`AdminController@storeCourse`) → menambah Lesson (`storeLesson`).
2. Konten materi disimpan sebagai **JSON array block** `{type: text|video|codepen, value}` di kolom `lessons.content`, dibangun oleh JS di `admin/edit-lesson.blade.php:130-213`.
3. Siswa membuka `lesson.blade.php:136` → `json_decode($lesson->content)` → render per block.
4. Block `video` → iframe YouTube (`lesson.blade.php:156`), block `codepen` → iframe CodePen dengan `/pen/` diganti `/embed/` (`lesson.blade.php:124-130`).

### 6.2 Sandbox & auto-grading (inti produk menurut PRD)
**TIDAK ADA.** Yang tersedia hanya embed iframe CodePen/YouTube. Tidak ada editor kode, evaluator, scoring, maupun tombol "Submit Code" yang disebut di `PRD.md:25`. Fitur ini adalah pekerjaan terbesar yang belum dikerjakan.

### 6.3 Progress belajar
- Tombol "Selesai" → `POST .../complete` → `syncWithoutDetaching` ke pivot `lesson_user` (`routes/web.php:62-66`).
- Persentase dihitung di model: `Course::progressPercentage()` = `completedLessonsCount / totalLessons * 100` (`app/Models/Course.php:31-36`).
- Dashboard `GET /dashboard` menghitung course terdaftar, total lesson selesai, course 100%, dan "lanjutkan belajar" (`routes/web.php:68-109`).
- Setelah selesai, JS di `lesson.blade.php:259-264` me-redirect ke lesson berikutnya.

### 6.4 Autentikasi & role
- **Manual** (bukan Breeze/Jetstream): `AuthController` untuk register/login/logout, `laravel/socialite` untuk Google.
- Register hanya menerima `role in:student,recruiter` (`AuthController.php:18`).
- Redirect berdasarkan role: `admin → /admin/dashboard`, `recruiter → /talent-hub`, selain itu `/dashboard` (`AuthController.php:48-55`, `GoogleAuthController.php:47-52`).
- Akun Google dibuat dengan `password => null` (`GoogleAuthController.php:39`).
- Tombol login Google **disembunyikan sementara** (commit `65ee99b`), tapi rutenya tetap aktif.

### 6.5 Monetisasi (Free vs PRO)
- Kolom `courses.access` hanya **label tampilan** (badge GRATIS/PREMIUM) di `course.blade.php:129`, `dashboard.blade.php:143`, `course-detail.blade.php:41`.
- **Tidak ada enforcement**: route `courses.show` dan `courses.lesson` tidak memeriksa `access` maupun role `premium` → materi premium terbuka untuk semua orang.
- Halaman `pricing.blade.php` mengarahkan ke **WhatsApp manual** `https://wa.me/6281717855832` (`pricing.blade.php:70,121`). Tidak ada payment gateway, tidak ada tabel langganan.
- Role `premium` hanya bisa di-set manual oleh admin (`AdminController@updateUserRole`, validasi `in:student,premium,recruiter`).

### 6.6 Talent Hub (Recruiter)
**100% statis/hardcoded.** Kandidat dan skill di-loop dari array literal di blade (`talent-hub.blade.php:72,117,168,216`) — tidak ada query database. Route-nya hanya butuh `auth`, tanpa cek role `recruiter`.

---

## 7. Deployment Hostinger (Tidak Standar)

Dokumentasi resmi ada di `agent.md:73-93`. Ringkasannya:

- **Webroot = root project** (`public_html/`), bukan `public_html/public`.
- Mekanisme: root `index.php` memuat `vendor/autoload.php` + `bootstrap/app.php`; root `.htaccess` me-rewrite file statis yang ada ke `public/`, sisanya ke `index.php` (root `.htaccess:9-12,30`).
- **Checklist manual setiap deploy:**
  1. Salin `public/index.php` → `public_html/index.php`
  2. Salin `public/.htaccess` → `public_html/.htaccess`
  3. Salin `public/build` → `public_html/build`
  4. `php artisan optimize:clear`
- Aset build di-commit ke git sehingga selalu ikut ter-deploy.
- ⚠️ Ada `public/build.zip` dan `public/rolepath.zip` (masing-masing ~0.2 MB, tidak di-track) — jika folder di-ZIP apa adanya, file ini ikut ter-upload dan **bisa diunduh publik**.
- `.env` **tidak** di-track ke git (aman), tetapi `.env.example` ikut ter-commit.

---

## 8. Gap: PRD vs Implementasi

| Fitur di `PRD.md` | Status | Bukti |
|---|---|---|
| Landing page, katalog kursus, lesson viewer | ✅ Ada | `welcome/course/course-detail/lesson.blade.php` |
| Autentikasi (email + Google), multi-role | ✅ Ada | `AuthController`, `GoogleAuthController` |
| Progress bar & dashboard siswa | ✅ Ada | `routes/web.php:68-109` |
| Admin kelola kursus & materi | ✅ Ada | `AdminController` (10 route) |
| **Interactive sandbox + auto-grading** | ❌ Belum ada | Hanya iframe CodePen (`lesson.blade.php:130`) |
| **Login friction saat "Submit Code"** | ❌ Belum ada | Tidak ada tombol submit |
| **Payment gateway PRO Rp 9.900** | ❌ Belum ada | Hanya link WhatsApp (`pricing.blade.php:70`) |
| **Paywall materi premium** | ❌ Belum ada | `access` tidak pernah dicek di route |
| **Career Path navigation** | ❌ Belum ada | Tidak ada model/tabel `career_paths` |
| **Recruiter Hub (data real, filter, kontak)** | ❌ Statis | Array hardcoded di `talent-hub.blade.php` |
| **Sertifikat & portofolio otomatis** | ❌ Belum ada | Tidak ada tabel `certificates`/`portfolios` |
| **Proteksi code injection (JS Worker)** | ❌ N/A | Relevan hanya bila sandbox ada |

---

## 9. Temuan Risiko & Prioritas

| # | Prioritas | Temuan | Lokasi |
|---|---|---|---|
| 1 | 🔴 Tinggi | MySQL lokal mati → seluruh aplikasi 500 | `.env:23-29` |
| 2 | 🔴 Tinggi | Route premium tidak di-enforce → materi berbayar terbuka | `routes/web.php:41,52` |
| 3 | 🔴 Tinggi | `/talent-hub` hanya `auth`, tanpa cek role → student bisa akses | `routes/web.php:111` |
| 4 | 🟠 Sedang | Feature test gagal: 500 `no such table: courses` (`RefreshDatabase` dikomentari) | `tests/Feature/ExampleTest.php:5` |
| 5 | 🟠 Sedang | Tidak ada test untuk fitur nyata (auth, progress, admin) | `tests/` |
| 6 | 🟠 Sedang | Migrasi duplikat `add_google_id_to_users_table` (2 file) | `database/migrations/2026_06_09_*`, `2026_06_10_*` |
| 7 | 🟡 Rendah | `GET /logout` (mutasi state via GET) | `routes/web.php:39` |
| 8 | 🟡 Rendah | Role `premium` diset manual oleh admin, tanpa tabel langganan | `AdminController.php:154-166` |
| 9 | 🟡 Rendah | `public/*.zip` berpotensi ikut ter-deploy & bisa diunduh | `public/build.zip`, `public/rolepath.zip` |
| 10 | 🟡 Rendah | `laravel/pint` terpasang tanpa `pint.json`; tidak ada CI | repo root |
| 11 | 🟡 Rendah | `resources/js/app.js` tidak pernah dimuat oleh layout | `layouts/app.blade.php:7` |

---

## 10. Referensi Silang

| Dokumen | Isi |
|---|---|
| `PRD.md` | Kebutuhan produk, Formula 4K, user persona, ruang lingkup fitur |
| `agent.md` | Blueprint UI landing page + instruksi deployment Hostinger (§73-93) |
| `task.md` | Tracker pengembangan per fase (status di dalamnya sudah usang) |
| `routes/web.php` | Seluruh 29 route aplikasi |
| `composer.json:35-70` | Skrip `setup`, `dev`, `test` |
| `vite.config.js` | Konfigurasi build aset & Tailwind 4 |
| `bootstrap/app.php` | Registrasi routing, health check `/up` |
