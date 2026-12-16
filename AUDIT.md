# Audit adversarial — Stealth RPC Agent (2026-12-16)

Scope: leak-check / fail-open, DNS, IPv6, header identifikasi, overclaim
README+submission, validasi respons RPC (provider jahat), timeout/retry.
Semua bug di bawah **direproduksi dulu** terhadap kode sebelum audit
(probe mock lokal), lalu diperbaiki dan dikunci dengan test di
`test/adversarial.test.mjs` (16 test baru; total 27/27 hijau, termasuk
11 test lama). Tidak ada daftar HackQuest / post X / repo publik / spend.

## Bug terbukti + perbaikan

| # | Severity | Bug (bukti sebelum fix) | Perbaikan |
|---|----------|--------------------------|-----------|
| 1 | **High** | Query RPC (termasuk `eth_getBalance` + alamat) dikirim **sebelum** leak-check. Proxy bocor (exit IP = direct IP) baru ketahuan setelah alamat terkirim. Tanpa `--leak-check`, nym mode tidak mengecek sama sekali. | Leak-check jadi **preflight** di nym mode (default on): proxy mati / IP sama / pengukuran gagal ⇒ abort sebelum query RPC apa pun, tanpa fallback direct. `--no-leak-check` = opt-out eksplisit (tanpa trafik direct, routing tidak terbukti, ada warning). Test membuktikan RPC mock menerima 0 query + 0 CONNECT saat proxy mati/bocor. |
| 2 | **High** | Verdict overclaim: `directIp=null, exitIp ada, attested` ⇒ `MIXNET_ROUTING_EVIDENCED` (padahal "IP berbeda" tidak pernah dibuktikan). `::ffff:1.2.3.4` vs `1.2.3.4` dan varian kompres IPv6 juga dianggap "berbeda"; `exitIp={}` lolos. | Verdict proven hanya bila kedua IP terukur, valid, dan berbeda setelah kanonikalisasi (`normalizeIp`, termasuk mapped-v6 bentuk dotted **dan hex** `::ffff:7f00:1`). Verdict baru `NYM_MODE_NO_DIRECT_IP` / `LEAK_CHECK_INVALID`. |
| 3 | **High** | `NYM_SOCKS5` menerima proxy **remote** (`socks5h://evil.example:1080`), `socks4://`, kredensial (diam-diam diabaikan), port 0. Proxy remote melihat IP asli + semua tujuan = mengalahkan mixnet, dan tetap bisa dapat verdict proven. Host `[::1]` malah rusak (`ENOTFOUND`). | Hanya `socks5h://` loopback (127/8, `::1`, localhost); kredensial/path/query ditolak; port 1–65535; bracket IPv6 distrip. |
| 4 | **High** | Dashboard publik menampilkan **direct IP penuh** + alamat watch + diagram "provider sees exit gateway" bahkan di mode direct. Evidence JSON menyimpan URL RPC utuh (API key di path/query bocor ke file yang dimaksudkan untuk dipublikasikan). | Dashboard: IP dimask (`a.b.*.*`), URL RPC diredaksi ulang, diagram kondisional per mode/verdict. Evidence: `rpc.url` diredaksi jadi origin saja. Dashboard diregenerasi (IP penuh hilang). Evidence mentah tetap berisi IP penuh — diperingatkan di CLI/README: publikasikan dashboard, bukan evidence. |
| 5 | **Medium** | Direct mode `fetch` mengikuti redirect: provider bisa 307 ke host lain / downgrade http dan query+alamat terkirim ulang ke sana (terbukti ke mock). Jalur proxy tidak redirect — inkonsisten. | `redirect: 'error'` di direct; proxy memang tidak pernah mengikuti redirect. |
| 6 | **Medium** | Respons RPC tidak divalidasi: id salah, result non-hex/angka/hilang/raksasa, body `null` (crash), error+result sekaligus — semua diterima/dicatat sebagai kebenaran chain. `chainId` tidak pernah dicek (provider mainnet/impersonator tetap menerima query alamat; label tBNB tetap). | Validasi bentuk JSON, `id` harus cocok, result hex quantity ≤32 byte, error⊕result. `eth_chainId` dicek **pertama** vs `EXPECTED_CHAIN_ID` (default 97); salah chain ⇒ abort sebelum query alamat. |
| 7 | **Medium** | TLS handshake tanpa timeout (stall >1800ms padahal timeout 600ms, berpotensi hang selamanya); tiap fase handshake dapat jatah timeout penuh (total bisa ~5×). Waiter handshake yang timeout tetap di antrean (misalign baca berikutnya); socket tutup tanpa error tidak membangunkan waiter; error socket telat bisa crash proses. | Satu deadline untuk connect+handshake+TLS+respons; waiter dibersihkan saat timeout; `close` membangunkan waiter; handler error permanen anti-crash. |
| 8 | **Medium** | HTTP parser menerima chunk size rusak (body kosong diam-diam), chunk terpotong, Content-Length bohong, status line sampah (`NaN`), body 2MB tanpa batas (DoS memori dari provider/exit jahat), header duplikat. | Parser strict: status line, chunk size/CRLF/terminator, Content-Length harus persis, header duplikat & chunked+CL ditolak, cap body 1MiB di jalur proxy **dan** direct. |
| 9 | **Medium** | Header `User-Agent: stealth-rpc-agent/0.1` memfingerprint pengguna tool ke provider (anonimity set kecil), bertentangan dengan klaim "no identifying User-Agent". | UA generik seragam `Mozilla/5.0` di kedua jalur; alamat tidak pernah di header (test). Sisa fingerprint TLS/JA3 + urutan header Node tetap ada — dicatat sebagai risiko sisa. |
| 10 | **Medium** | RPC http publik diterima di direct mode (alamat plaintext); RPC private/loopback diterima di nym mode (exit akan dial localhost/LAN-nya sendiri); kredensial di URL RPC; `--timeout NaN/-5` dan flag tanpa nilai lolos. `destPort 70000` wrap diam-diam jadi port lain; host CRLF lolos. | HTTPS wajib (http hanya loopback dev); nym menolak host private/loopback (termasuk mapped-v6); kredensial URL ditolak; timeout integer 100–300000; flag wajib bernilai; validasi dest host/port sebelum connect; tujuan private via proxy ditolak di `httpRequest`. |
| 11 | **Low** | Overclaim teks: "100% traffic (RPC+leak-check) via nym" (kaki direct leak-check memang direct), reproduce.sh seolah menghasilkan verdict proven padahal tidak pernah attest, attestation digambarkan seperti bukti proses, X post present-tense sebelum E2E ada. | Klaim diluruskan di README/DRAFT_SUBMISSION; reproduce.sh tidak pernah attest sendiri; attestation disebut operator assertion; X draft diberi gate "jangan post sebelum E2E". |
| 12 | **Low** | `setup` hash mismatch meninggalkan binary executable lama; hash dari release yang sama (bukan bukti anti-compromise); `run-nym-client` tidak verifikasi ulang binary + perubahan `NYM_PORT/PROVIDER` diam-diam diabaikan config lama. | Binary mismatch dihapus; caveat same-release ditulis; run-time re-verify hash; warning config lama. |

Yang sudah benar sebelum audit (diverifikasi, tidak diubah perilakunya):
ATYP=domain selalu (DNS di exit, terbukti hostname unresolvable), tidak
ada retry/fallback direct di kode agent, read-only allow-list, TLS
verify default on, verdict unattested untuk SOCKS biasa, dashboard
escaping, exit-policy warning port non-443.

## Sisa risiko (jujur)

- ~~E2E mixnet belum terbukti~~ **TERBUKTI putaran dua** (2026-12-16,
  `evidence/nym-e2e-2026-12-16.txt`): websocket gateway ditunnel lewat
  egress proxy resmi VM (CONNECT :9000), provider segar dari nym-api,
  verdict `MIXNET_ROUTING_EVIDENCED`. Sisa caveat: direct IP = IP egress
  proxy, replikasi egress bersih via `scripts/vps-e2e.sh` belum jalan.
- **Attestation = assertion operator.** Proxy lokal jahat bisa merutekan
  echo-check lewat exit tapi RPC direct (selective routing); tidak ada
  cek client-side yang bisa membantahnya. Mitigasi hanya: binary resmi
  hash-verified + operator yang memulai prosesnya.
- **Echo service melihat kedua IP** (direct + exit, detik yang sama) —
  bisa mengaitkan lewat timing bila logging. `--no-leak-check`
  menghindarinya tapi routing jadi tidak terbukti.
- Provider tetap melihat **alamat yang diquery + timing + pola query**
  tetap (chain→block→balance); exit melihat host tujuan (SNI/Host) +
  timing + volume ciphertext. Reuse alamat antar sesi tetap mengaitkan.
- Fingerprint TLS (JA3/JA4 Node) dan perilaku HTTP manual bisa
  membedakan agent ini dari browser/wallet umum di mata provider/exit.
- Evidence JSON mentah = direct IP + exit IP + alamat + timestamp presisi.
  Jangan dipublikasikan; dashboard yang dimask yang aman dibagikan.
- Provider RPC tetap bisa **berbohong soal nilai** (block/balance) —
  validasi bentuk/chain tidak membuktikan kebenaran isi. Perlu
  cross-check multi-provider (roadmap) untuk itu.

## Putaran dua (2026-12-16) — e2e + audit lanjutan

E2E tembus (detail + error persis tiap attempt di
`evidence/nym-e2e-2026-12-16.txt`): tunnel CONNECT lewat egress proxy,
patch bug config init 1.1.86, provider docs terbukti mati → provider
segar dari described set. Bug baru ditemukan, direproduksi, diperbaiki,
dikunci test (`test/adversarial2.test.mjs`; total 30/30):

| # | Severity | Bug | Perbaikan |
|---|----------|-----|-----------|
| R2-1 | Medium | Host private lolos di nym mode: CGNAT `100.64/10`, TEST-NET, NAT64 `64:ff9b::a00:1` & 6to4 yang membungkus IP private, `localhost.` (trailing dot) | `isPrivateOrLoopbackHost`: strip trailing dot, CGNAT, dokumentasi, discard `100::/64`, judge IP embedded NAT64/6to4 |
| R2-2 | Medium | Proxy `evil.localhost` diteruskan ke resolver (wildcard DNS bisa menunjuk off-box) | `localhost` dipin ke `127.0.0.1` tanpa lookup; `*.localhost` ditolak |
| R2-3 | Low | RPC IP-literal selalu gagal TLS identity (dicek vs "localhost") — fail-closed tapi rusak | `checkServerIdentity` vs IP tujuan; terbukti cert SAN IP cocok diterima, tidak cocok ditolak |
| R2-4 | Low | Evidence JSON (IP penuh) tertulis mode default 644 | mode `0600` + chmod |
| R2-5 | Low | Env `HTTP(S)_PROXY` tidak diungkap: "direct IP" bisa IP egress proxy | warning eksplisit di evidence |
| R2-6 | Medium (ops) | Provider default docs mati (blackhole 120 dtk), `run --provider` diabaikan diam-diam, init 1.1.86 menulis config yang ditolak run-nya sendiri | `scripts/pick-provider.py` provider segar; patch config otomatis di run script; arch check di setup |

Sisa risiko tambahan: hostname RPC yang resolve ke IP private di exit
(DNS rebinding sisi exit) tidak bisa dicegah client-side — bergantung
exit policy; provider RPC tetap bisa berbohong soal nilai (perlu
cross-check multi-provider, roadmap).
