<div align="center">

# tahsilat

**Türkiye'deki ödeme altyapıları için tek API.**<br>
iyzico, PayTR ve Türkiye'deki bankaların çoğunun sanal POS'u tek bir Rust kütüphanesinde ve kendi sunucunuzda çalışan bir REST servisinde: 3D Secure, ortak ödeme sayfası, ön provizyon, imzalı webhook'lar ve her sağlayıcının kendi referans koduyla test edilmiş hash'ler.

[![CI](https://github.com/YusufSizmaz/tahsilat/actions/workflows/ci.yml/badge.svg)](https://github.com/YusufSizmaz/tahsilat/actions/workflows/ci.yml)
[![Lisans: MIT veya Apache-2.0](https://img.shields.io/badge/lisans-MIT%20%2F%20Apache--2.0-blue)](#lisans)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)](https://www.rust-lang.org)

Türkçe · [English](README.en.md)

</div>

---

Türkiye'de e-ticaret yapan her ekip aynı entegrasyonu baştan yazıyor:

- Her sağlayıcı isteği farklı imzalıyor:
  - iyzico `random + path + body` üzerinden HMAC hesaplıyor.
  - PayTR on alanı sabit bir sırayla birleştiriyor ve bildirimde salt'ı **ikinci** sıraya koyuyor.
  - NestPay bankaları gönderilen tüm alanları PHP'nin doğal sıralamasıyla diziyor; `|` ve `\` karakterlerini kaçışlıyor.
  - Garanti terminal numarasını dokuz haneye tamamlayıp SHA1'in içine, onu da SHA512'nin içine koyuyor; Yapı Kredi anahtarınızın hash'inin hash'ini alıyor.
- 3D Secure demek otomatik gönderilen formlar kurmak, bankadan dönen POST'u karşılamak ve onu **doğrulamak** demek. En sık atlanan adım da bu doğrulama.
- Tutar bir API'de `"149.9"`, diğerinde `"149.90"`, bir başkasında `14990` olarak gönderiliyor.

Hash'te tek bir bayt kayarsa canlıda `Guvenlik Kodu hatali` görürsünüz. **tahsilat** bu işi bir kez ve doğru yapar, bunu bilinen-cevap testleriyle kanıtlar ve hepsine tek bir arayüz sunar.

## 30 saniyede deneyin

```sh
cargo run -p tahsilat-server -- --demo
# imaj yayınlandıktan sonra: docker run --rm -p 8080:8080 ghcr.io/yusufsizmaz/tahsilat
```

<http://localhost:8080> adresini açın. Demo mağaza, içindeki **mock banka** üzerinden ödeme alır. Gerçek bir 3D Secure turu yapılır: imzalı banka sayfası, doğrulanan dönüş, yönlendirme ve ödeme kaydı. Hiçbir hesaba gerek yoktur.

![Demo: ödeme formu, mock banka 3D Secure sayfası, onaylanan ödeme](docs/screenshots/flow.png)

## Sağlayıcılar

| Sağlayıcı | Bankalar | 3D Secure | Ortak ödeme sayfası | Ön provizyon + kapama | İade | İptal | Sorgu | Taksit |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| **iyzico** | tüm kartlar | ✅ | ✅ Checkout Form | ✅ | ✅ | ✅ | ✅ | ✅ |
| **PayTR** | tüm kartlar | ✅ Direkt API | ✅ iFrame | — | ✅ | iade ile | ✅ | ✅ |
| **NestPay / EST** (`3d`, `3d_pay`) | İşbank, Halkbank, Ziraat, TEB, Şekerbank, Finansbank (eski), Anadolubank, ING, Alternatif, Türkiye Finans, Akbank (eski POS) | ✅ | — | ✅ | ✅ | ✅ | ✅ | — |
| **Garanti BBVA** (GVP, `3d`, `3d_pay`) | Garanti BBVA | ✅ | — | — | ✅ | ✅ | ✅ | — |
| **PayFor** (`3d`, `3d_pay`, `3d_host`) | QNB; kendi adresleriyle diğer PayFor bankaları | ✅ | — | — | ✅ | ✅ | ✅ | — |
| **InterPos** (`3d`, `3d_pay`, `3d_host`) | DenizBank | ✅ | — | — | ✅ | ✅ | ✅ | — |
| **PosNet** | Yapı Kredi | ✅ | — | — | ✅ | ✅ | ✅ | — |
| **PayFlex** (MPI + VPOS) | VakıfBank; Ziraat ve İşbank PayFlex ön ayarları | ✅ | — | — | ✅ | ✅ | ✅ | — |
| **Mock** (yerel, hesap gerekmez) | — | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ |

Banka ön ayarları yalnızca adresleri verir; üye işyeri hesabınızın hangi altyapıda olduğunu bankanız söyler. Her satırın bilinen-cevap testleri var, ama yalnızca sağlayıcıların herkese açık test materyaliyle: canlıya çıkmadan önce kendi bilgilerinizle bir sandbox ödemesi deneyin (bkz. [Durum](#durum)).

## İki kullanım şekli

### 1. Rust kütüphanesi olarak

```toml
[dependencies]
tahsilat = { git = "https://github.com/YusufSizmaz/tahsilat" }
```

```rust
use tahsilat::providers::nestpay::{Bank, Nestpay, NestpayConfig};
use tahsilat::{Callback, Gateway};

let pos = Nestpay::new(NestpayConfig::new(Bank::Isbank, client_id, store_key, api_user, api_password));

// 1. 3D Secure'u başlat: bu HTML'i müşterinin tarayıcısına gönder.
let session = pos.start_3ds(&odeme).await?;
let html = session.next_action.to_html();

// 2. Banka callback_url'e POST eder. Doğrula ve provizyonu al.
let payment = pos.complete_3ds(&Callback::from_form(&body)).await?;
if payment.is_approved() {
    println!("{} tahsil edildi (onay kodu {:?})", payment.amount.unwrap(), payment.auth_code);
}
```

`Nestpay` yerine `Garanti`, `Posnet`, `Iyzico` ya da başka bir sağlayıcı yazdığınızda kodun geri kalanı aynı kalır. Sahte bir dönüş `Error::InvalidSignature` hatası verir. Reddedilen kart ise hata **değildir**: banka gerekçesiyle birlikte `PaymentStatus::Declined` durumunda bir ödeme döner.

Aynı arayüz geri kalanını da kapsar: `start_hosted` (sağlayıcının kendi ödeme sayfası, kart verisi size uğramaz), `start_3ds_preauth` + `capture` (şimdi bloke et, kargoda tahsil et), `refund`, `cancel`, `status` ve `installments`. İki 3D adımı arasında durum saklaması gereken bankalar bunu `session.resume` içinde döner; `complete_3ds_resumed` ile geri verirsiniz.

### 2. Her dilden kullanılabilen bir ödeme sunucusu olarak

`tahsilat-server` tek bir çalıştırılabilir dosyadır. PHP, Node, Python ya da .NET backend'iniz tek bir REST API'yi çağırır. Sunucu sağlayıcılarla konuşur, 3D Secure geçişini yönetir, her dönüşü doğrular ve size imzalı webhook gönderir.

```mermaid
sequenceDiagram
    participant Shop as Backend'iniz
    participant T as tahsilat-server
    participant B as Müşterinin tarayıcısı
    participant P as Banka / iyzico / PayTR
    Shop->>T: POST /v1/payments
    T->>P: 3D Secure başlat (imzalı)
    T-->>Shop: 201 { redirect_url }
    Shop->>B: redirect_url'e yönlendir
    B->>P: 3D Secure sayfası (SMS kodu)
    P->>T: sonuç (POST dönüşü / bildirim)
    T->>T: hash doğrula, provizyon al, kaydet
    T->>B: 303 → success_url?order_id=…&status=approved
    T-)Shop: webhook payment.approved (HMAC imzalı)
```

```sh
curl -X POST https://odeme.example.com/v1/payments \
  -H "Authorization: Bearer $TAHSILAT_API_KEY" -H "Content-Type: application/json" \
  -d '{
    "provider": "isbank",
    "order_id": "SIP-1001",
    "amount": "149.90",
    "installment": 3,
    "card": { "holder_name": "Ali Yılmaz", "number": "4355084355084358", "expiry_month": 12, "expiry_year": 2030, "cvv": "000" },
    "customer": { "id": "C1", "first_name": "Ali", "last_name": "Yılmaz", "email": "ali@example.com", "ip": "85.34.78.112",
                  "address": { "line": "Moda Cd. 1", "city": "Istanbul" } },
    "success_url": "https://magaza.example.com/tesekkurler",
    "failure_url": "https://magaza.example.com/odeme-basarisiz"
  }'
# → 201 {"order_id":"SIP-1001","status":"pending","redirect_url":"https://odeme.example.com/v1/3ds/SIP-1001?t=…"}
```

Müşteriyi `redirect_url` adresine yönlendirin. 3D Secure bitince müşteri `success_url?order_id=…&status=approved` adresine döner, siz de `payment.approved` webhook'unu alırsınız.

`card` alanını göndermezseniz müşteri kartını iyzico'nun ya da PayTR'ın kendi sayfasına girer; kart verisi sunucularınıza hiç uğramaz (PCI DSS SAQ A). `"preauth": true` eklerseniz tutar yalnızca bloke edilir; kargoya verince `POST /v1/payments/SIP-1001/capture` ile tahsil edersiniz.

Diğer işlemler: `GET /v1/payments/SIP-1001`, `GET /v1/payments?status=approved`, `POST /v1/payments/SIP-1001/refund` (kısmi ya da tam), `POST /v1/payments/SIP-1001/cancel`, `GET /v1/payments/SIP-1001/events` ve `GET /v1/installments?provider=iyzico&bin=552879&amount=1000.00`.

Ödemeler ve gönderilecek webhook'lar SQLite'ta tutulur; yeniden başlatmada bir şey kaybolmaz. Dönüşü kaybolan ve `pending` kalan ödemeler sağlayıcıya otomatik olarak yeniden sorulur. `docker compose up` kalıcı bir diskle çalıştırır ([docker-compose.yml](docker-compose.yml)).

📖 [API referansı](docs/api.md) · 🔏 [Webhook doğrulama](docs/webhooks.md) (Node, PHP, Python, Rust) · ⚙️ [Örnek yapılandırma](examples/tahsilat.example.toml) · 🧭 [Tasarım notları](docs/design.md)

## Mimari

İki crate, tek yönlü bağımlılık. Kütüphane hiçbir sunucu kavramını bilmez; sunucu ise "temiz mimari" katmanlarına ayrılmıştır. İç katmanlar dış katmanları **hiç** import etmez ve bu kural `tests/architecture.rs` ile testte denetlenir.

```mermaid
flowchart LR
    subgraph server["tahsilat-server"]
        http["http<br/>router, DTO, hata eşleme"] --> app["application<br/>kullanım senaryoları + port trait'leri"]
        infra["infrastructure<br/>SQLite, oturum kasası, kilitler, webhook"] --> app
        app --> domain["domain<br/>ödeme kaydı, durum geçişleri"]
        root["app.rs<br/>composition root"] --> http & infra
    end
    app --> lib
    subgraph lib["tahsilat (kütüphane)"]
        gw["Gateway trait + types"] --- prov["providers/*<br/>her biri bir feature"]
        prov --> kit["providers/kit<br/>ortak banka yardımcıları"]
    end
```

| Katman | Sorumluluk | Bilmediği |
|---|---|---|
| `domain` | `PaymentRecord`, geçiş kuralları (ön provizyon, geç gelen başarılı bildirim, iade tavanı), hangi geçişin hangi webhook'u ürettiği | axum, SQLite, tokio, HTTP |
| `application` | Oluşturma, 3D dönüşü, sunucu bildirimi, iade, iptal, kapama, yenileme, mutabakat. Sipariş kilidi ve dönüşün siparişe bağlanması tek yerde | Somut depo, HTTP |
| `infrastructure` | `PaymentStore`, `SessionVault`, `OrderLocks` port'larının SQLite ve bellek içi uygulamaları; webhook gönderici | HTTP |
| `http` | İnce handler'lar, istek/yanıt DTO'ları, `AppError` → JSON hata kodu | Kalıcılık ayrıntıları |
| `config` | TOML + ortam değişkeni → `Arc<dyn Gateway>` | — |

Kütüphane tarafında her sağlayıcı yalnızca kendine özgü olanı tutar: mesaj formatı, hash tarifi, durum kodları. mdStatus politikası, kart alanı süzme, banka yanıtı ayrıştırma, HTTP gönderimi ve `Payment`/`OperationResult` kurulumu `providers/kit.rs` içinde bir kez yazılmıştır. Gizli anahtarlar `Secret` tipindedir: loglanmaz, bellekten silinir.

```
crates/tahsilat/src
├── gateway.rs, money.rs, crypto.rs, secret.rs, error.rs
├── types/          card · customer · request · session · payment
└── providers/      kit · xml · iyzico/ · paytr · nestpay/ · garanti/ · payfor · interpos · posnet/ · payflex/ · mock
crates/tahsilat-server/src
├── domain/         payment
├── application/    ports · service · payments · operations · callbacks · reconcile · error
├── infrastructure/ sqlite · vault · locks · webhook
├── http/           router · auth · extract · dto · error · payments · callbacks · providers · pages · demo
├── config/         mod · providers
└── app.rs          composition root
```

## Doğruluk: beklenen değerler nereden geliyor?

Bir ödeme kütüphanesi ancak hash'leri kadar güvenilirdir. Kodu kendisiyle karşılaştıran bir test ise hiçbir şey kanıtlamaz. Testlerdeki her beklenen değer sağlayıcıların kendi kaynaklarından gelir:

| Sağlayıcı | Kaynak |
|---|---|
| PayTR | dev.paytr.com'daki resmi örnek kodların (PHP/Python/Node) ürettiği token'lar (Direkt API, iFrame, bildirim, iade, sorgu, taksit, BIN), `openssl` ile çapraz kontrol edildi |
| NestPay | [mews/pos](https://github.com/mewebstudio/pos) test paketindeki sabit vektörler, buna **gerçek bir Ziraat banka dönüşü** de dahil; resmi Payten *3D Modeli ver3* dokümanındaki örnek; Asseco test ortamının kabul ettiği bir form hash'i |
| iyzico | Resmi `iyzipay-node` SDK'sındaki `IYZWSv2` algoritması, bağımsız olarak hesaplandı; iyzico dokümantasyonundaki yanıt imzası örneği; istek alan sıraları SDK'nın istek modellerinden |
| Garanti | mews/pos test paketindeki vektörler, buna hash'i bankanın kendi `hashparamsval` değeriyle doğrulanan **gerçek bir Garanti 3D dönüşü** de dahil |
| PayFor, InterPos, PosNet | mews/pos test paketindeki vektörler (Python `hashlib` ile bağımsız olarak yeniden hesaplandı), bankanın kaçışlı URL'leri olduğu gibi bırakılmış gerçek dönüşler dahil |

mews/pos yalnızca davranış referansı ve test vektörü kaynağı olarak kullanıldı; oradan kod kopyalanmadı.

Bunun üzerine her sağlayıcı, imzaları **sağlayıcının yapacağı gibi yeniden hesaplayan** sahte HTTP sunucularına (wiremock) karşı çalıştırılır; sunucu testleri de REST API üzerinden uçtan uca ödeme yapar: tekrarlanan ve sahte dönüşler, çift iade, ön provizyon/kapama ve webhook imzaları dahil.

```
cargo test --workspace --all-features     # 263 test; ağ ve hesap gerekmez
```

## Güvenlik

- **Para asla float değildir.** Tutarlar tam sayı kuruş olarak tutulur. JSON'da string olarak gelmelidir (`"149.90"`); sayı olarak gelen `149.9` reddedilir.
- **Kart verisi:**
  - Bellekten silinir (`zeroize`) ve her `Debug` çıktısında maskelenir (`552879******0008`).
  - Loglanmaz, ödeme kaydına ve veritabanına yazılmaz.
  - Kart verisini taşıyan 3D sayfası tahmin edilemez bir token'la **tek seferlik** sunulur; açılmayan sayfa 15 dakikada silinir.
- **Gizli anahtarlar** (`Secret` tipi) hiçbir log ya da `Debug` çıktısında görünmez, bellekten silinir.
- **Her dönüş doğrulanır:** banka hash ve MAC'leri, PayTR bildirim hash'i, iyzico dönüş ve yanıt imzaları. Karşılaştırmalar sabit zamanlıdır. Başka bir siparişe ait dönüş, bankadan provizyon istenmeden **önce** reddedilir. Bankanın hash'i tutarı kapsamıyorsa (Garanti) tutar tarayıcıdan gelene güvenilmeden ikinci bir hash'le doğrulanır.
- **Siparişinizi başkası reddettiremez.** Hiçbir şey kanıtlamayan sonuçlar (ödenmemiş bir Checkout Form token'ı, bankanın açamadığı paketler) siparişi reddetmez, `pending` bırakır.
- **Sipariş başına tek işlem.** Dönüş, iade, iptal, kapama ve yenileme sipariş bazında kilitlenir: tekrarlanan dönüş çift çekim yapamaz, eşzamanlı iadeler fazla iade yapamaz. Sonuçlanmış bir ödeme durum sorgusuyla geri alınmaz.
- **Yarım 3D (mdStatus 2-4) varsayılan olarak kapalıdır**, çünkü ters ibraz riski size geçer.
- **API açık başlamaz:** en az 16 karakterlik `api_keys` olmadan sunucu (demo dışında) çalışmaz.
- **PCI DSS:** Kart alanları kendi ödeme sayfanızdaysa kart verisi sunucunuzdan geçer ve sunucunuz PCI kapsamına girer (SAQ D). **Ortak ödeme sayfası** modunda (iyzico Checkout Form, PayTR iFrame) kart sağlayıcının sayfasına girilir, siz SAQ A'da kalırsınız.

Bir güvenlik açığı mı buldunuz? Bkz. [SECURITY.md](SECURITY.md).

## Yol haritası

- [x] Garanti BBVA, Yapı Kredi PosNet, VakıfBank PayFlex, QNB PayFor, DenizBank InterPos
- [x] Ortak ödeme sayfası (iyzico Checkout Form, PayTR iFrame)
- [x] Ön provizyon ve provizyon kapama (iyzico, NestPay)
- [x] Kalıcı depolama ve kaybolmayan webhook kuyruğu (SQLite)
- [ ] Yeni sağlayıcılar: Sipay, Param, Akbank yeni API, Kuveyt Türk, Albaraka (PosNet V1)
- [ ] Diğer bankalar için ön provizyon; kayıtlı kart ve tekrarlayan ödeme
- [ ] Çoklu sunucu için PostgreSQL deposu
- [ ] Rust çekirdekten Node.js ve Python paketleri
- [ ] Mutabakat (settlement) dışa aktarımı

## Durum

**v0.1, ön sürüm.** Hash ve imza mantığı sağlayıcıların referans vektörleriyle doğrulandı ve akışlar testlerle kapsandı, ancak henüz hiçbir sağlayıcının gerçek test ortamında (sandbox) ödeme denenmedi; bunun için üye işyeri bilgileri gerekir. Herkese açık kaynakların netleştirmediği kararlar kodda `// UNVERIFIED:` ile işaretli (örneğin PayFlex Ziraat ve İşbank adresleri, bazı durum kodu eşlemeleri). Canlıya çıkmadan önce mutlaka bir sandbox ödemesi deneyin; beklenmedik bir yanıt görürseniz [issue açın](https://github.com/YusufSizmaz/tahsilat/issues).

## Katkı

Issue ve PR'lar memnuniyetle karşılanır, özellikle yeni sağlayıcılar. Tek kural: **yeni bir sağlayıcı, o sağlayıcının kendi dokümanından ya da SDK'sından alınmış test vektörleriyle gelir.** Bkz. [CONTRIBUTING.md](CONTRIBUTING.md).

## Lisans

[Apache 2.0](LICENSE-APACHE) veya [MIT](LICENSE-MIT); hangisini isterseniz.

*tahsilat bağımsız bir açık kaynak projedir; iyzico, PayTR, Asseco/Payten ya da herhangi bir bankayla bağlantısı yoktur. İsimler yalnızca uyumluluğu belirtmek için kullanılmıştır.*
