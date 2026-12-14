# Güvenlik

## Açık bildirme

Bir güvenlik açığı bulduysanız lütfen herkese açık issue **açmayın**.
GitHub'daki **Security → Report a vulnerability** bağlantısıyla (özel güvenlik
bildirimi) yazın; bildirim yalnız depo sahibine görünür.

Bildirimde şunlar işe yarar:

- etkilenen sürüm ya da commit,
- açığı yeniden üretme adımları,
- olası etki (ör. kimlik doğrulama atlatma, yetki yükseltme, sır sızıntısı).

## Desteklenen sürüm

Yalnız `main` dalının son hâli desteklenir; düzeltmeler oraya gelir.

## Kapsam

Panelin kendi kodu (FastAPI backend, React frontend, `verify-auth.py`, nftables
yönetimi). OpenVPN, Docker ve işletim sistemi açıkları ilgili projelere bildirilmelidir.
