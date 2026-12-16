# Secura beta: deploy ke Render Free

Salin empat file konfigurasi dari folder ini ke root proyek hasil cleanup (sejajar dengan app/, ml/, models/ dan requirements.txt). Jangan mengganti requirements.txt: requirements-runtime.txt khusus container.

1. Buat repository PRIVATE GitHub bernama secura-backend (tanpa README otomatis bila repo lokal sudah berisi file).
2. Pastikan .env, .venv/, datasets/raw/, datasets/processed/, reports/ dan __pycache__/ tidak ikut commit. Periksa git status sebelum commit. Jangan publish raw datasets tanpa review lisensi.
3. Push proyek ke repository private. Pertahankan baseline training di komputer lokal.
4. Di Render, buat Blueprint dari repository tersebut ATAU Web Service manual (Docker, Free, Singapore, health path /health). Jangan membuat kedua layanan sekaligus. Blueprint menggunakan render.yaml.
5. Isi GOOGLE_SAFE_BROWSING_API_KEY dan SECURA_DEV_API_KEY di dashboard Render. Gunakan key beta baru; jangan berbagi key via chat, GitHub atau aplikasi rilis publik. Jangan membuka akses pengguna umum.
6. Deploy, periksa log; model divalidasi pada tahap build dan kembali dimuat saat startup. Jika gagal karena paket, jangan sembarang upgrade versi model atau dependency: catat log dan cocokkan versi dengan artifact. Tidak ada penggantian model.
7. Setelah Render memberikan URL asli, GET /health; status harus ready, ai_ready true, ai_shadow_mode true, threat_intelligence_configured true, heuristic_ready true. Endpoint /health dapat mengembalikan HTTP 200 walau degraded; jangan mengandalkan tanda deploy sukses saja. Test POST /api/v1/analyze dengan X-Secura-Key pada klien pengujian privat; jangan masukkan secret ke query string.
8. Sebelum memberikan akses di luar tester terbatas, tambahkan autentikasi yang sesuai, batas request/kuota, monitoring, tinjau kebijakan privacy dan lisensi. Semaphore backend hanya membatasi concurrency, bukan request per pengguna. Jangan menjanjikan URL pasti aman.

Dockerfile memakai Python 3.10, satu worker, user non-root, dan hanya file inference. Runtime dependency mempertahankan versi pin asli. Docker build dan runtime pada Render belum diuji dari workspace ini (Docker tidak tersedia); deployment belum dilakukan. Free 512 MB perlu uji penggunaan RAM; cold start mungkin ~1 menit. Jangan melakukan upgrade plan berbayar tanpa keputusan pengguna.
