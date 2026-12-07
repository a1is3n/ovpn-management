# Kurulum Rehberi

Debian 12 (Bookworm) üzerinde tek sunucuya kurulum. Örneklerdeki adresler:

| Örnek | Anlamı |
|-------|--------|
| `203.0.113.10` | Sunucunun public IP'si (istemcilerin bağlandığı adres) |
| `192.168.10.5` | Sunucunun iç ağ IP'si |
| `10.9.0.0/23` | VPN istemci ağı (`OPENVPN_SUBNET`) |
| `vpn.example.com` | Panelin HTTPS adresi |

Kendi değerlerinizle değiştirin.

## 1. Sistem paketleri

```bash
apt update
apt install -y openvpn easy-rsa python3-bcrypt python3-sqlalchemy \
  git curl ca-certificates gnupg nftables netcat-openbsd openssl

echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-ip-forward.conf
sysctl --system
```

`python3-bcrypt` ve `python3-sqlalchemy`, host'ta çalışan `verify-auth.py` içindir.
Debian 12 gereklidir: panel imajındaki `nft` sürümü host'unkiyle uyumlu olmalı.

## 2. Docker

Docker'ı resmi apt deposundan kurun, ardından kendi firewall kurallarını yazmasını
kapatın. Aksi halde Docker'ın kuralları panelin nftables tablosuyla çakışır:

```bash
cat > /etc/docker/daemon.json <<'EOF'
{
  "iptables": false
}
EOF
systemctl restart docker
```

Bu ayarla Docker'ın varsayılan köprü ağında internet olmaz. Panel `network_mode: host`
ile çalıştığı ve imaj host ağında derlendiği için sorun değildir; aynı sunucuya
başka container eklerseniz onları da host ağında çalıştırın.

## 3. Sertifikalar

İstemci sertifikası üretilmez; kimlik doğrulama kullanıcı adı + geçiş kodu iledir.

```bash
make-cadir /etc/openvpn/easy-rsa && cd /etc/openvpn/easy-rsa
./easyrsa init-pki
./easyrsa build-ca nopass
./easyrsa gen-req server nopass
./easyrsa sign-req server server
./easyrsa gen-dh
openvpn --genkey secret /etc/openvpn/ta.key

cp pki/ca.crt pki/issued/server.crt pki/private/server.key pki/dh.pem /etc/openvpn/
chmod 600 /etc/openvpn/server.key /etc/openvpn/ta.key
```

`ca.crt` ve `ta.key` her `.ovpn` profiline gömülür; panel onları `/etc/openvpn`'den okur.

## 4. OpenVPN yapılandırması

`/etc/openvpn/server.conf`:

```
port 1194
proto udp
dev tun

ca   /etc/openvpn/ca.crt
cert /etc/openvpn/server.crt
key  /etc/openvpn/server.key
dh   /etc/openvpn/dh.pem
tls-auth /etc/openvpn/ta.key 0

server 10.9.0.0 255.255.254.0
topology subnet
keepalive 10 120
cipher AES-256-GCM
auth SHA256
persist-key
persist-tun
user nobody
group nogroup
verb 2

# Panel entegrasyonu
management 127.0.0.1 7505
auth-user-pass-verify /etc/openvpn/verify-auth.py via-file
script-security 2
username-as-common-name
client-config-dir /etc/openvpn/ccd
verify-client-cert none
explicit-exit-notify 1

# Route'lar ve DNS panelin Ayarlar sayfasından bu dosyaya yazılır.
# Buraya push "dhcp-option DNS ..." satırı EKLEMEYİN: panelin ayarını ezer.
config /etc/openvpn/panel/push-routes.conf
```

```bash
mkdir -p /etc/openvpn/ccd /etc/openvpn/panel
touch /etc/openvpn/panel/push-routes.conf
# Panel container'ı /etc/openvpn'in tamamını değil yalnız ccd/, panel/, ca.crt ve
# ta.key'i görür: CA özel anahtarı ve server.conf container'a hiç girmez.
# Debian, /etc/openvpn/*.conf dosyalarının her birini ayrı VPN sanabilir:
sed -i '/^#AUTOSTART="all"/a AUTOSTART="server"' /etc/default/openvpn
systemctl daemon-reload
```

`redirect-gateway` yoktur: yalnız paneldeki route'lar tünelden geçer (split-tunnel).

### Dönüş yolu

Host'ta NAT kullanılmaz; iç ağdaki sistemler VPN istemcilerini gerçek `10.9.x`
adresleriyle görür. Bunun için iç ağın yönlendiricisinde VPN ağını sunucuya gösteren
bir statik route gerekir:

```
10.9.0.0/23 → 192.168.10.5
```

Bu route yoksa istemciler bağlanır ama hiçbir şeye erişemez (paketler gider, yanıt
dönmez). Public IP'nin UDP 1194'ü sunucuya yönlendirilmiş olmalı.

## 5. Panel

```bash
git clone <bu repo> /opt/ovpn-management
cd /opt/ovpn-management
mkdir -p data
cp .env.example .env
sed -i "s/BURAYA_OPENSSL_RAND_HEX_32_CIKTISI/$(openssl rand -hex 32)/" .env
```

`.env`'de en az şunları düzenleyin: `ADMIN_PASSWORD`, `OPENVPN_SUBNET`,
`OPENVPN_ENDPOINT`, `CORS_ORIGINS`, `PORTAL_URL`, `BRAND_NAME`.

```bash
docker compose up --build -d
curl -s http://127.0.0.1:8001/api/health      # {"status":"ok"}
nft list table inet ovpn_filter
```

Veritabanı `data/ovpn_management.db` olarak oluşur; migration'lar açılışta kendiliğinden
çalışır. `--build` her güncellemede gerekir (frontend imajın içine derlenir).

## 6. verify-auth.py

OpenVPN her bağlantıda bu betiği çalıştırır; betik panelin veritabanını okur.

```bash
cp /opt/ovpn-management/backend/verify-auth.py /etc/openvpn/verify-auth.py
chmod 755 /etc/openvpn/verify-auth.py

mkdir -p /etc/systemd/system/openvpn@server.service.d
cat > /etc/systemd/system/openvpn@server.service.d/override.conf <<'EOF'
[Unit]
# Panelin SIGHUP'ı OpenVPN'i yeniden başlatır; varsayılan sınır art arda
# yeniden başlatmalarda servisi kalıcı durdurur.
StartLimitIntervalSec=0

[Service]
Environment=DATABASE_URL=sqlite:////opt/ovpn-management/data/ovpn_management.db
EOF

# OpenVPN 'nobody' olarak çalışır ve veritabanını okumak zorundadır.
chgrp nogroup /opt/ovpn-management/data/ovpn_management.db
chmod 640     /opt/ovpn-management/data/ovpn_management.db
chmod o+x     /opt/ovpn-management /opt/ovpn-management/data

systemctl daemon-reload
systemctl enable --now openvpn@server
journalctl -u openvpn@server -f
```

`StartLimitIntervalSec` `[Unit]` bölümünde olmalı; `[Service]` altında yok sayılır.

## 7. HTTPS ile yayınlama

Panel yalnız `127.0.0.1:8001`'de dinler. İki seçenek:

**Cloudflare Tunnel:** Cloudflare Zero Trust'ta bir tünel oluşturun, hostname'i
`http://127.0.0.1:8001`'e yönlendirin, token'ı `.env`'de `CLOUDFLARE_TUNNEL_TOKEN`'a
yazın ve:

```bash
docker compose --profile tunnel up -d
```

**Ters vekil (nginx, Caddy vb.):** aynı host'ta HTTPS'i sonlandırıp `127.0.0.1:8001`'e
iletin ve gerçek istemci IP'sini `X-Forwarded-For` ile geçirin.

Ardından `https://vpn.example.com/admin/login` adresinde `.env`'deki admin bilgileriyle
giriş yapın. İlk girişte 2FA kurulumu zorunludur.

## 8. İlk ayarlar

Panelde **Ayarlar** sayfası:

- **Sunucu adresi:** istemcilerin bağlanacağı IP/alan adı (`.ovpn`'deki `remote`).
- **DNS sunucuları** ve **split-tunnel route'ları:** tüm istemcilere gönderilir.
  Değişince OpenVPN yeniden yüklenir ve bağlı istemciler yeniden bağlanır.
- **SMTP** (isteğe bağlı): kullanıcı davet ve geçiş kodu e-postaları için. STARTTLS
  ya da 465 zorunludur, sertifika doğrulanır.

Sonra **Gruplar & ACL** sayfasında erişim profillerini ve kuralları, **Kullanıcılar**
sayfasında kullanıcıları ve cihazları oluşturun.

## Güncelleme

```bash
cd /opt/ovpn-management
git pull
docker compose up --build -d          # tünel kullanıyorsanız: --profile tunnel
```

`backend/verify-auth.py` değiştiyse `/etc/openvpn/`'a yeniden kopyalayın.

### Eski kurulumdan geçiş: `push-routes.conf` artık `/etc/openvpn/panel/` altında

Panel container'ı artık `/etc/openvpn`'in tamamını değil yalnız `ccd/`, `panel/`,
`ca.crt` ve `ta.key`'i görür (CA özel anahtarı ve `server.conf` container'a girmez).
`/etc/openvpn/push-routes.conf` kullanan bir kurulumu güncellemeden ÖNCE:

```bash
mkdir -p /etc/openvpn/panel
mv /etc/openvpn/push-routes.conf /etc/openvpn/panel/push-routes.conf
# server.conf'a dokunmadan eski yolu yeni dosyaya bağlayın…
ln -s panel/push-routes.conf /etc/openvpn/push-routes.conf
# …ya da server.conf'taki satırı `config /etc/openvpn/panel/push-routes.conf` yapın
# (bir sonraki OpenVPN yeniden başlatmasında geçerli olur).
```

`.env`'de `OPENVPN_PUSH_ROUTES_FILE` tanımlıysa onu da yeni yola çevirin. Sonra
yukarıdaki güncelleme komutlarını çalıştırın; panel açılışta eksik yol görürse
`docker compose logs` içinde `[Startup] WARNING` satırıyla söyler.

## Sorun giderme

| Belirti | Bakılacak yer |
|---------|---------------|
| Bağlantı reddediliyor | `journalctl -u openvpn@server` — verify-auth'un ret nedeni |
| verify-auth veritabanını açamıyor | `DATABASE_URL` drop-in'i ve dosya izinleri (adım 6) |
| Bağlanıyor ama hiçbir yere erişemiyor | Dönüş route'u (adım 4), erişim profili ve kurallar; Gruplar sayfasındaki simülatör |
| Panoda canlı bağlantı yok | `echo "status 3" \| nc 127.0.0.1 7505` — `management` satırı |
| `/api/health` 503 | Panelin üstünde çıkan uyarı ve "Host’u Onar" düğmesi (master admin) |
| Aynı cihaz sürekli kopup bağlanıyor | Aynı `.ovpn` iki cihaza kurulmuş: her cihaza ayrı profil verin |
