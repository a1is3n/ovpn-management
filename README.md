# OpenVPN Yönetim Paneli

OpenVPN sunucusu için web tabanlı yönetim paneli. Kullanıcıları, cihazları, erişim
profillerini ve nftables erişim kurallarını tek arayüzden yönetir. Kimlik doğrulama
**kullanıcı adı + geçiş kodu** ile yapılır: istemci sertifikası dağıtmak gerekmez.

FastAPI (Python) backend, React/TypeScript frontend, SQLite veritabanı.

## Özellikler

| Özellik | Ayrıntı |
|---------|---------|
| **Kullanıcı ve cihaz yönetimi** | Kullanıcı oluştur, cihaz ekle; her cihaz kendi `.ovpn` profilini, sabit VPN IP'sini ve kullanıcı adını alır |
| **Sertifikasız kimlik doğrulama** | `auth-user-pass-verify` ile veritabanına karşı bcrypt doğrulaması |
| **Erişim profilleri** | Kullanıcı birden fazla profile atanabilir; kurallar birleşerek uygulanır |
| **nftables ACL** | Ağ/IP, tek port, port listesi ve aralık (`443`, `80,443`, `8000-8010`); tüm tablo tek işlemde (atomik) yeniden kurulur |
| **Politika simülatörü** | "Bu cihaz şu adrese şu porttan erişebilir mi?" sorusunu, firewall'a dokunmadan, çekirdekle aynı kural sırasıyla yanıtlar |
| **Denetim kaydı ve geri alma** | Her ACL değişikliği önce/sonra durumuyla loglanır, tek tıkla geri alınabilir |
| **Canlı pano** | Management Interface üzerinden anlık bağlantılar, trafik, 24 saatlik grafik, IP havuzu doluluğu |
| **Split-tunnel** | Genel route'lar ve DNS panelden; kullanıcıya özel route'lar CCD ile |
| **Admin 2FA** | TOTP zorunlu, yedek kodlar, güvenilir cihaz |
| **Kullanıcı portalı** | Kullanıcı kendi profilini indirir; admin izin verirse cihaz ekler/siler |
| **Kayıtlar** | Olay kaydı, günlük kullanım özeti, CSV/Excel/PDF dışa aktarma, isteğe bağlı syslog aynalama |
| **Uyarılar** | Sık yeniden bağlanma (aynı profil iki cihazda), IP havuzu doluluğu, firewall sapması |
| **PWA** | Mobil ve masaüstünde ana ekrana eklenebilir |

## Mimari

```
İstemci ──UDP 1194──▶ OpenVPN (host)
                        │  auth-user-pass-verify → verify-auth.py (panelin SQLite DB'sini okur)
                        ▼
                      tun0 ──▶ nftables "inet ovpn_filter" (panel yönetir) ──▶ iç ağ

Tarayıcı ──HTTPS──▶ (ters vekil veya Cloudflare Tunnel) ──▶ 127.0.0.1:8001
                                                      Docker, network_mode: host
                                                      FastAPI + React (uvicorn)
```

- OpenVPN host'ta çalışır; panel Docker içindedir ama `network_mode: host` ile host'un
  ağını paylaşır. Böylece `nft` komutları host çekirdeğine uygulanır ve panel
  Management Interface'e (`127.0.0.1:7505`) erişir.
- Panel yalnız kendi `inet ovpn_filter` tablosunu yönetir; host'taki diğer firewall
  tablolarına dokunmaz.
- Panel yalnız `127.0.0.1:8001` üzerinde dinler. İnternete açmak için önüne HTTPS
  sonlandıran bir ters vekil ya da Cloudflare Tunnel konur.

## Kurulum

Adım adım rehber: **[KURULUM.md](KURULUM.md)**

Kısaca:

1. Debian 12 üzerinde OpenVPN, easy-rsa ve Docker (`"iptables": false`) kur.
2. CA, sunucu sertifikası, DH ve TLS-auth anahtarı üret (istemci sertifikası yok).
3. `server.conf`'a panel satırlarını ekle (management, `auth-user-pass-verify`, CCD).
4. Repoyu klonla, `.env.example`'ı `.env` olarak kopyalayıp doldur,
   `docker compose up --build -d`.
5. `verify-auth.py`'yi `/etc/openvpn/`'a kopyala, OpenVPN'e veritabanı yolunu ver.
6. Paneli HTTPS ile yayınla (ters vekil ya da `docker compose --profile tunnel up -d`).

## Yapılandırma

Tüm ayarlar `.env` dosyasındadır; açıklamalı örnek: [`.env.example`](.env.example).
Öne çıkanlar:

| Değişken | Anlamı |
|----------|--------|
| `BRAND_NAME` | Arayüzde, e-postalarda ve 2FA uygulamasında görünen ad (değişince yeniden başlatmak yeter) |
| `OPENVPN_SUBNET` | VPN istemci ağı; netmask, ağ geçidi, firewall ve CCD buradan türetilir |
| `OPENVPN_ENDPOINT` | İstemcilerin bağlanacağı public IP ya da alan adı (`.ovpn`'deki `remote`) |
| `NFT_TABLE` | Panelin yönettiği nftables tablosu (varsayılan `ovpn_filter`) |
| `SYSLOG_TARGET` | VPN oturum olaylarının gönderileceği syslog adresi (`host:port`, boş = kapalı) |
| `REPORT_TIMEZONE` | Günlük kullanım raporlarının takvim günü (varsayılan `Europe/Istanbul`) |

SMTP, DNS, split-tunnel route'ları, CA/TLS-auth içeriği panelin Ayarlar sayfasından
girilir.

## Geliştirme ve test

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
pytest                      # repo kökünden; SIMULATION modunda, gerçek nft/OpenVPN gerekmez

cd frontend
npm ci
npx tsc --noEmit && npm run build
```

Testler geçici bir SQLite veritabanıyla çalışır; host'ta hiçbir şeye dokunmaz.

## Güvenlik notları

- `.env` dosyasını repoya koymayın; `JWT_SECRET` ve `ADMIN_PASSWORD` güçlü olmalı.
- Panel `127.0.0.1`'e bağlıdır ve istemci IP'sini vekilin gönderdiği başlıktan okur.
  Portu doğrudan dışarı açmayın: oran sınırlaması ve denetim kaydındaki IP güvenilmez olur.
- Veritabanı dosyası 2FA sırlarını taşır: `0640 root:nogroup` olmalı (OpenVPN'in
  düştüğü `nobody` kullanıcısı okuyabilsin, başkası okuyamasın).
- Hiçbir erişim profiline dahil olmayan cihaz hiçbir yere erişemez (son kural reddeder).

## Lisans

Copyright (C) 2026 a1is3n

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). Kullanabilir,
değiştirebilir ve dağıtabilirsiniz; değiştirilmiş sürümü dağıtan ya da ağ
üzerinden hizmet olarak sunan, kaynak kodunu aynı lisansla açmak zorundadır.
