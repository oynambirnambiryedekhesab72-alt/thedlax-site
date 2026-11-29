# -*- coding: utf-8 -*-
"""
THEDLAX BOT - Web sitesi (bağımsız)

Bu dosya botun dışında, kendi hosting'inde çalışır:  python site.py
  /            Ana sayfa: tanıtım, "Botu Ekle" ve "Discord ile Giriş" butonları
  /giris       Discord OAuth2 girişi (sadece kullanıcı adı + sunucu listesi izni ister)
  /sunucular   Yönetebildiğin sunucular: botu varsa "Yönet", yoksa "Botu Ekle"
  /s/<id>      Sunucu paneli: genel, karşılama (hoş geldin), koruma, seviye, sezon, otomod kuralları
  /gizlilik    Gizlilik
  /bot-ws      (bot için) bot buraya kendisi bağlanır; panel verisi bu köprüden bota sorulur

Ortam değişkenleri:
  DISCORD_CLIENT_ID       Developer Portal > General Information > Application ID
  DISCORD_CLIENT_SECRET   Developer Portal > OAuth2 > Client Secret
  WEB_BASE_URL            bu sitenin adresi, örn. https://panel.ornek.com   (sonunda / olmasın)
  PANEL_ANAHTARI          uzun rastgele şifre (en az 16 karakter), botta da AYNISI olmalı
  (isteğe bağlı) PORT, BOT_ADI, BOT_PERMISSIONS, WEB_SECRET
Developer Portal > OAuth2 > Redirects kısmına  WEB_BASE_URL + /cb  eklenmeli.
"""
import os
import sys
import json
import time
import hmac
import html
import hashlib
import secrets
import asyncio
from collections import deque
from urllib.parse import urlencode

from aiohttp import web, ClientSession, ClientTimeout, WSMsgType

CID = os.getenv("DISCORD_CLIENT_ID", "").strip()
CSECRET = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
BASE = os.getenv("WEB_BASE_URL", "").strip().rstrip("/")
ANAHTAR = os.getenv("PANEL_ANAHTARI", "").strip()
BOT_ADI = os.getenv("BOT_ADI", "THEDLAX BOT").strip()
GUVENLI = BASE.startswith("https://")
SIR = (os.getenv("WEB_SECRET") or hashlib.sha256(("td-site:" + ANAHTAR + CSECRET).encode()).hexdigest()).encode()
OTURUM = {}          # sid -> {"uid","ad","avatar","token","guilds","bit","zamanlar"}

MESAJLAR = {
    "ok": ("ok", "✅ Kaydedildi."), "test": ("ok", "🧪 Test mesajı gönderildi."), "kural": ("ok", "✅ Kural listesi güncellendi."),
    "hata": ("hata", "❌ Geçersiz bir değer girildi, değişiklik yapılmadı."), "sinir": ("hata", "⏳ Çok hızlı. Birkaç saniye bekle."),
    "kanalyok": ("hata", "❌ Önce bir karşılama kanalı seç ve kaydet."), "limit": ("hata", "❌ En fazla 10 kural olabilir."),
}
SEKMELER = [("genel", "⚙️ Genel"), ("karsilama", "👋 Karşılama"), ("koruma", "🛡️ Koruma"), ("seviye", "📈 Seviye"),
            ("sezon", "🏆 Sezon"), ("kurallar", "📏 Otomod")]
# Botun ihtiyaç duyduğu izinler (bit değerleri): davet bağlantısı bunlarla oluşturulur
IZIN_BITLERI = [0, 1, 2, 4, 5, 6, 7, 10, 11, 13, 14, 15, 16, 18, 20, 21, 24, 27, 28, 29, 34, 38, 40]


class KopruYok(Exception):
    """Bot şu an siteye bağlı değil (ya da cevap vermedi)."""


class Kopru:
    """Bota giden tek WebSocket bağlantısı. Bot siteye bağlanır, site bu bağlantıdan bota soru sorar."""

    def __init__(self):
        self.ws = None
        self.bekleyen = {}
        self.sayac = 0
        self.stat = None
        self.stat_zaman = 0.0

    def bagli(self):
        return self.ws is not None and not self.ws.closed

    async def cagir(self, islem, timeout=10, **arg):
        if not self.bagli():
            raise KopruYok()
        self.sayac += 1
        i = self.sayac
        gelecek = asyncio.get_running_loop().create_future()
        self.bekleyen[i] = gelecek
        try:
            await self.ws.send_str(json.dumps({"id": i, "islem": islem, "arg": arg}, ensure_ascii=False))
            yanit = await asyncio.wait_for(gelecek, timeout)
        except (asyncio.TimeoutError, ConnectionError, RuntimeError):
            raise KopruYok()
        finally:
            self.bekleyen.pop(i, None)
        if not yanit.get("ok"):
            raise KopruYok()
        return yanit["veri"]

    async def stat_guncelle(self):
        if time.time() - self.stat_zaman < 60 or not self.bagli():
            return
        self.stat_zaman = time.time()
        try:
            self.stat = await self.cagir("istatistik", timeout=3)
        except KopruYok:
            pass


kopru = Kopru()


def e(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def imza(b):
    return hmac.new(SIR, b, hashlib.sha256).hexdigest()


def csrf_uret(sid):
    return imza(("csrf:" + sid).encode())[:32]


def client_id():
    return CID or (kopru.stat or {}).get("app_id", "")


def izin_degeri():
    ham = os.getenv("BOT_PERMISSIONS", "").strip()
    return int(ham) if ham.isdigit() else sum(1 << b for b in IZIN_BITLERI)


def davet_url(guild_id=None):
    q = {"client_id": client_id(), "permissions": str(izin_degeri()), "scope": "bot applications.commands"}
    if guild_id:
        q.update(guild_id=str(guild_id), disable_guild_select="true")
    return "https://discord.com/oauth2/authorize?" + urlencode(q)


def avatar_url(o):
    if o.get("avatar"):
        return f"https://cdn.discordapp.com/avatars/{o['uid']}/{o['avatar']}.png?size=64"
    return f"https://cdn.discordapp.com/embed/avatars/{(int(o['uid']) >> 22) % 6}.png"


def sunucu_ikon(gd):
    if gd.get("icon"):
        return f"https://cdn.discordapp.com/icons/{gd['id']}/{gd['icon']}.png?size=128"
    return None


def yonetebilir_perm(gd):
    try:
        p = int(gd.get("permissions", 0))
    except (TypeError, ValueError):
        p = 0
    return bool(gd.get("owner")) or bool(p & 0x8) or bool(p & 0x20)


# ----------------------------------------------------------------------
# HTML iskeleti
# ----------------------------------------------------------------------
CSS = """
:root{--bg:#0e1117;--bg2:#161b24;--bg3:#1e2530;--kenar:#2a3342;--yazi:#e9edf4;--soluk:#97a3b8;--ana:#5865f2;--ana2:#7983f5;--yesil:#2fd566;--kirmizi:#f0555a}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--yazi);line-height:1.55}
a{color:var(--ana2);text-decoration:none}a:hover{text-decoration:underline}
.nav{position:sticky;top:0;z-index:5;background:rgba(14,17,23,.85);backdrop-filter:blur(10px);border-bottom:1px solid var(--kenar)}
.nav .ic{max-width:1100px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:16px}
.logo{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;color:var(--yazi)}.logo img{width:32px;height:32px;border-radius:50%}
.nav .bosluk{flex:1}.kisi{display:flex;align-items:center;gap:8px;color:var(--soluk);font-size:14px}.kisi img{width:28px;height:28px;border-radius:50%}
.btn{display:inline-block;border:0;border-radius:10px;padding:10px 18px;font:inherit;font-weight:700;cursor:pointer;background:var(--ana);color:#fff}
.btn:hover{background:var(--ana2);text-decoration:none}.btn.ikinci{background:var(--bg3);border:1px solid var(--kenar);color:var(--yazi)}
.btn.yesil{background:var(--yesil);color:#06260f}.btn.kucuk{padding:6px 12px;font-size:14px}.btn.tehlike{background:var(--kirmizi)}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
.hero{text-align:center;padding:70px 10px 40px}.hero h1{font-size:clamp(32px,6vw,56px);margin:0 0 14px;line-height:1.1}
.hero h1 span{background:linear-gradient(90deg,#7983f5,#2fd566);-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{max-width:640px;margin:0 auto 26px;color:var(--soluk);font-size:18px}.hero .butonlar{display:flex;gap:12px;justify-content:center;flex-wrap:wrap}
.istat{display:flex;gap:30px;justify-content:center;margin-top:34px;color:var(--soluk)}.istat b{display:block;font-size:26px;color:var(--yazi)}
.izgara{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:16px;margin-top:20px}
.kart{background:var(--bg2);border:1px solid var(--kenar);border-radius:14px;padding:18px}.kart h3{margin:0 0 6px}.kart p{margin:0;color:var(--soluk);font-size:15px}
.sunucu{display:flex;align-items:center;gap:14px}.sunucu .ikon{width:56px;height:56px;border-radius:50%;background:var(--bg3);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:20px;overflow:hidden;flex:none}
.sunucu .ikon img{width:100%;height:100%}.sunucu .ad{font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.sunucu .alt{margin-top:8px}
.sekmeler{display:flex;gap:6px;flex-wrap:wrap;margin:16px 0;border-bottom:1px solid var(--kenar);padding-bottom:10px}
.sekmeler a{padding:8px 14px;border-radius:9px;color:var(--soluk);font-weight:600}.sekmeler a.aktif{background:var(--bg3);color:var(--yazi)}.sekmeler a:hover{text-decoration:none;background:var(--bg2)}
fieldset{border:1px solid var(--kenar);border-radius:12px;margin:0 0 16px;padding:14px 16px;background:var(--bg2)}legend{padding:0 8px;font-weight:700}
label{display:block;margin:10px 0 4px;font-weight:600;font-size:14px}.ipucu{color:var(--soluk);font-size:13px;margin:2px 0 6px}
input[type=text],input[type=number],select,textarea{width:100%;background:var(--bg);color:var(--yazi);border:1px solid var(--kenar);border-radius:9px;padding:9px 11px;font:inherit}
textarea{min-height:110px;resize:vertical}input[type=checkbox]{width:18px;height:18px;vertical-align:middle;margin-right:8px;accent-color:var(--ana)}
.cb{display:flex;align-items:center;margin:10px 0;font-weight:600}.cb input{flex:none}
.satir{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.bildirim{padding:12px 16px;border-radius:10px;margin:14px 0;font-weight:600}.bildirim.ok{background:#12301d;border:1px solid #1f6b3a;color:#7df0a5}.bildirim.hata{background:#3a1519;border:1px solid #7a2a31;color:#ff9aa0}
.onizleme{background:#313338;border-radius:8px;padding:12px 14px;display:flex;gap:12px;margin-top:8px}.onizleme .av{width:40px;height:40px;border-radius:50%;background:var(--ana);flex:none;display:flex;align-items:center;justify-content:center;font-weight:800}
.onizleme .ad{font-weight:700}.onizleme .ad small{color:#949ba4;font-weight:400;margin-left:6px}.onizleme .mt{white-space:pre-wrap;word-break:break-word;margin-top:2px}
.etiket{background:#3c4270;color:#c9cdfb;border-radius:4px;padding:0 4px}
.kural{display:flex;align-items:center;justify-content:space-between;gap:10px;background:var(--bg);border:1px solid var(--kenar);border-radius:10px;padding:10px 14px;margin:8px 0}
footer{border-top:1px solid var(--kenar);color:var(--soluk);text-align:center;padding:22px;font-size:14px}code{background:var(--bg3);padding:1px 6px;border-radius:5px}
"""

SABLON = """<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>@@BASLIK@@</title><meta name="description" content="@@ACIKLAMA@@"><link rel="icon" href="@@LOGO@@"><style>@@CSS@@</style></head><body>
<div class="nav"><div class="ic"><a class="logo" href="/"><img src="@@LOGO@@" alt="">@@BOTADI@@</a><div class="bosluk"></div>@@NAVSAG@@</div></div>
<main>@@MESAJ@@@@GOVDE@@</main><footer>© @@BOTADI@@ • <a href="/gizlilik">Gizlilik</a> • Discord ile bağlantılı değildir, Discord Inc. ile ilişkisi yoktur.</footer>@@SCRIPT@@</body></html>"""


def bot_bilgi():
    st = kopru.stat or {}
    return st.get("ad") or BOT_ADI, st.get("avatar") or "https://cdn.discordapp.com/embed/avatars/0.png"


def sayfa(istek, baslik, govde, mesaj=None, script="", aciklama="", govde_oznitelik=""):
    ad, logo = bot_bilgi()
    o = istek.get("oturum")
    if o:
        sag = (f"<span class='kisi'><img src='{e(avatar_url(o))}' alt=''>{e(o['ad'])}</span>"
               "<a class='btn ikinci kucuk' href='/sunucular'>Sunucularım</a><a class='btn ikinci kucuk' href='/cikis'>Çıkış</a>")
    else:
        sag = f"<a class='btn ikinci kucuk' href='{e(davet_url())}'>➕ Botu Ekle</a><a class='btn kucuk' href='/giris'>Discord ile Giriş</a>"
    msj = ""
    if mesaj in MESAJLAR:
        tur, metin = MESAJLAR[mesaj]
        msj = f"<div class='bildirim {tur}'>{metin}</div>"
    scr = f"<script nonce='{istek['nonce']}'>{script}</script>" if script else ""
    cikti = (SABLON.replace("@@BASLIK@@", e(baslik)).replace("@@ACIKLAMA@@", e(aciklama or baslik))
             .replace("@@LOGO@@", e(logo)).replace("@@CSS@@", CSS).replace("@@BOTADI@@", e(ad))
             .replace("@@NAVSAG@@", sag).replace("@@MESAJ@@", msj).replace("<body>", f"<body{govde_oznitelik}>")
             .replace("@@SCRIPT@@", scr).replace("@@GOVDE@@", govde))
    return web.Response(text=cikti, content_type="text/html", charset="utf-8")


def secenek_html(secenekler, secili, bos=None):
    p = [f"<option value=''>{e(bos)}</option>"] if bos else []
    for d, et in secenekler:
        p.append(f"<option value='{e(d)}'{' selected' if str(d) == str(secili) else ''}>{e(et)}</option>")
    return "".join(p)


def cb(ad, etiket, acik, ipucu=""):
    ip = f"<div class='ipucu' style='margin:-4px 0 6px 26px'>{ipucu}</div>" if ipucu else ""
    return f"<label class='cb'><input type='checkbox' name='{ad}'{' checked' if acik else ''}>{etiket}</label>{ip}"


# ----------------------------------------------------------------------
# Sekmeler (veri: bottan gelen anlık görünüm)
# ----------------------------------------------------------------------
def sekme_genel(v):
    a = v["a"]
    return (f"<fieldset><legend>🌍 Dil</legend><p class='ipucu'>Bot mesajlarının dili. Seçilen dilde yazılır (kanal/rol şablonları dahil).</p>"
            f"<select name='dil'>{secenek_html([('tr', 'Türkçe'), ('az', 'Azərbaycanca'), ('en', 'English')], a['dil'])}</select></fieldset>"
            f"<fieldset><legend>📜 Log kanalı</legend><p class='ipucu'>Moderasyon ve güvenlik olayları buraya yazılır.</p>"
            f"<select name='log'>{secenek_html(v['kanallar'], a['log'], '(kapalı)')}</select></fieldset>")


def sekme_karsilama(v):
    a, h = v["a"], v["a"]["hg"]
    yer = "".join(f"<span class='etiket'>{x}</span> " for x in ("{uye}", "{isim}", "{sunucu}", "{sayi}"))
    bot_ad = v["g"]["bot_ad"]
    return (f"<fieldset><legend>👋 Hoş geldin mesajı</legend>"
            f"<label>Kanal</label><select name='hg_kanal'>{secenek_html(v['kanallar'], h['kanal'], '(kapalı)')}</select>"
            f"<label>Mesaj</label><div class='ipucu'>Kullanabileceğin değişkenler: {yer}</div>"
            f"<textarea id='hg_mesaj' name='hg_mesaj' maxlength='1000'>{e(h['mesaj'])}</textarea>"
            f"<label>Önizleme</label><div class='onizleme'><div class='av'>{e((bot_ad or 'B')[:1].upper())}</div>"
            f"<div><div class='ad'>{e(bot_ad)} <small>BOT</small></div><div class='mt' id='onizle'></div></div></div>"
            + cb("hg_ayril", "Üye ayrılınca da mesaj yaz", h["ayril"]) + "</fieldset>"
            f"<fieldset><legend>🎭 Otorol</legend><p class='ipucu'>Katılan herkese otomatik verilecek rol. Botun rolünün altındaki, tehlikeli yetkisi olmayan roller listelenir.</p>"
            f"<select name='otorol'>{secenek_html(v['roller'], a['otorol'], '(kapalı)')}</select></fieldset>")


def sekme_koruma(v):
    a = v["a"]
    gv, yh, lk, alt = a["guv"], a["yh"], a["lk"], a["alt"]
    return (f"<fieldset><legend>🛡️ Otomatik moderasyon</legend>"
            + cb("kufur", "Küfür filtresi", gv.get("kufur")) + cb("spam", "Spam / flood filtresi", gv.get("spam"))
            + cb("davet", "Sunucu daveti engelle", gv.get("davet")) + cb("link", "Tüm linkleri engelle", gv.get("link"))
            + f"<label>Ek yasaklı kelimeler</label><div class='ipucu'>Her satıra bir kelime (en fazla 100).</div>"
              f"<textarea name='kufur_ekstra'>{e(chr(10).join(a['ekstra']))}</textarea></fieldset>"
            f"<fieldset><legend>🧪 Yeni hesap filtresi</legend>" + cb("yh_acik", "Açık", yh["acik"]) +
            f"<div class='satir'><div><label>En az hesap yaşı (gün)</label><input type='number' name='yh_gun' min='1' max='365' value='{int(yh['gun'])}'></div>"
            f"<div><label>Eylem</label><select name='yh_eylem'>{secenek_html([('uyar', 'Sadece uyar'), ('timeout', 'Susturma (timeout)'), ('kick', 'At (kick)')], yh['eylem'])}</select></div></div></fieldset>"
            f"<fieldset><legend>🔗 Link beyaz listesi</legend>" + cb("lk_acik", "Açık", lk["acik"], "Listede olmayan sitelerin linkleri silinir. Yetkililer muaf.") +
            f"<label>İzinli siteler</label><div class='ipucu'>Her satıra bir alan adı (örn. youtube.com).</div>"
            f"<textarea name='lk_alanlar'>{e(chr(10).join(lk['alanlar']))}</textarea></fieldset>"
            f"<fieldset><legend>🕵️ Alt hesap uyarısı</legend>" + cb("alt_acik", "Açık", alt["acik"]) +
            f"<div class='satir'><div><label>Uyarı kanalı</label><select name='alt_kanal'>{secenek_html(v['kanallar'], alt['kanal'], '(log kanalı)')}</select></div>"
            f"<div><label>Hassasiyet (1 çok hassas – 6 az hassas)</label><input type='number' name='alt_esik' min='1' max='6' value='{int(alt['esik'])}'></div></div></fieldset>")


def sekme_seviye(v):
    sv = v["a"]["sv"]
    return (f"<fieldset><legend>📈 Seviye sistemi</legend>" + cb("sv_acik", "Açık", sv["acik"]) +
            f"<div class='satir'><div><label>Seviye atlama duyurusu</label><select name='sv_mod'>"
            f"{secenek_html([('kanal', 'Kanalda'), ('dm', 'Özel mesajla'), ('kapali', 'Duyurma')], sv['mod'])}</select></div>"
            f"<div><label>Duyuru kanalı</label><select name='sv_kanal'>{secenek_html(v['kanallar'], sv['kanal'], '(mesajın yazıldığı kanal)')}</select></div>"
            f"<div><label>XP çarpanı</label><input type='number' name='sv_carpan' step='0.1' min='0.1' max='5' value='{float(sv['carpan'])}'></div></div></fieldset>")


def sekme_sezon(v):
    sz = v["a"]["sz"]
    od = sz["odul"]
    return (f"<fieldset><legend>🏆 Aylık XP sezonu</legend><p class='ipucu'>Her ay sıfırlanan sıralama. Ay sonunda ilk 3'e ödül verilir.</p>"
            + cb("sz_acik", "Açık", sz["acik"]) +
            f"<div class='satir'><div><label>🥇 1. ödül (🪙)</label><input type='number' name='sz1' min='0' max='10000000' value='{int(od[0])}'></div>"
            f"<div><label>🥈 2. ödül (🪙)</label><input type='number' name='sz2' min='0' max='10000000' value='{int(od[1])}'></div>"
            f"<div><label>🥉 3. ödül (🪙)</label><input type='number' name='sz3' min='0' max='10000000' value='{int(od[2])}'></div></div>"
            f"<div class='satir'><div><label>Birincinin rolü</label><select name='sz_rol'>{secenek_html(v['roller'], sz['rol'], '(yok)')}</select></div>"
            f"<div><label>Sezon sonu duyuru kanalı</label><select name='sz_kanal'>{secenek_html(v['kanallar'], sz['kanal'], '(log kanalı)')}</select></div></div></fieldset>")


def sekme_kurallar(v, csrf):
    kurallar = v["a"]["kurallar"]
    liste = "".join(
        f"<div class='kural'><div><b>{e(k['tetik'])}</b> ≥ {int(k['adet'])} ihlal / {int(k['pencere'])} dk → <b>{e(k['eylem'])}</b>"
        + (f" ({int(k['sure'])} dk)" if k['eylem'] == 'timeout' else "") + "</div>"
        f"<form method='post' style='margin:0'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='bolum' value='kural_sil'>"
        f"<button class='btn kucuk tehlike' name='no' value='{i}'>Sil</button></form></div>"
        for i, k in enumerate(kurallar)) or "<p class='ipucu'>Henüz kural yok.</p>"
    ekle = (f"<fieldset><legend>➕ Yeni kural</legend><form method='post'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='bolum' value='kural_ekle'>"
            f"<div class='satir'><div><label>Ne olunca?</label><select name='tetik'>{secenek_html([('uyari', 'Uyarı alınca'), ('kufur', 'Küfür edince'), ('link', 'Yasak link atınca')], 'uyari')}</select></div>"
            f"<div><label>Kaç ihlal?</label><input type='number' name='adet' min='1' max='50' value='3'></div>"
            f"<div><label>Kaç dakika içinde?</label><input type='number' name='pencere' min='1' max='1440' value='10'></div>"
            f"<div><label>Ceza</label><select name='eylem'>{secenek_html([('uyar', 'Sadece log'), ('timeout', 'Susturma'), ('kick', 'At'), ('ban', 'Yasakla')], 'timeout')}</select></div>"
            f"<div><label>Susturma süresi (dk)</label><input type='number' name='sure' min='1' max='40320' value='60'></div></div>"
            f"<p><button class='btn yesil'>Kuralı ekle</button></p></form></fieldset>")
    return f"<fieldset><legend>📏 Özel otomod kuralları (en fazla 10)</legend>{liste}</fieldset>{ekle}"


ONIZLE_JS = """
(function(){var t=document.getElementById('hg_mesaj'),o=document.getElementById('onizle');if(!t||!o)return;
var s=document.body.dataset;function g(){var m=t.value.split('{uye}').join('@Yeni Üye').split('{isim}').join('Yeni Üye')
.split('{sunucu}').join(s.sunucu).split('{sayi}').join(s.sayi);o.textContent=m;}t.addEventListener('input',g);g();})();
"""


# ----------------------------------------------------------------------
# Sayfalar
# ----------------------------------------------------------------------
def cerez(yanit, ad, deger, omur):
    yanit.set_cookie(ad, deger, max_age=omur, httponly=True, samesite="Lax", secure=GUVENLI, path="/")


def hiz_sinir(o, limit=30):
    simdi = time.time()
    d = o.setdefault("zamanlar", deque(maxlen=limit))
    if len(d) >= limit and simdi - d[0] < 60:
        return True
    d.append(simdi)
    return False


def bot_yok_sayfasi(istek):
    return sayfa(istek, "Bot çevrimdışı", "<div class='hero'><h1>Bot şu an <span>çevrimdışı</span></h1>"
                 "<p>Panel, botla konuşabilmek için botun açık olmasını bekliyor. Birkaç dakika sonra tekrar dene.</p>"
                 "<div class='butonlar'><a class='btn' href='javascript:location.reload()'>Yenile</a></div></div>")


@web.middleware
async def ara(request, handler):
    request["nonce"] = secrets.token_urlsafe(12)
    sid = request.cookies.get("td_sid", "")
    o = OTURUM.get(sid)
    request["oturum"] = o if (o and o["bit"] > time.time()) else None
    if request["oturum"]:
        o["sid"] = sid
    try:
        await kopru.stat_guncelle()
        yanit = await handler(request)
    except web.HTTPException as ex:
        yanit = ex
    except KopruYok:
        yanit = bot_yok_sayfasi(request)
    except Exception as ex:
        print(f"site hatası: {type(ex).__name__}: {ex}")
        yanit = web.Response(text="Bir hata oluştu. Lütfen daha sonra tekrar dene.", status=500)
    yanit.headers["X-Content-Type-Options"] = "nosniff"
    yanit.headers["X-Frame-Options"] = "DENY"
    yanit.headers["Referrer-Policy"] = "same-origin"
    yanit.headers["Content-Security-Policy"] = (
        f"default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; style-src 'self' 'unsafe-inline'; "
        f"script-src 'nonce-{request['nonce']}'; base-uri 'none'; frame-ancestors 'none'")
    return yanit


async def ana(istek):
    st = kopru.stat or {}
    uyeler = f"{int(st.get('uye', 0)):,}".replace(",", ".")
    ozellikler = [
        ("🛡️ Güvenlik", "Küfür, spam, davet ve link filtreleri, yeni hesap kontrolü, alt hesap uyarısı ve özel otomod kuralları."),
        ("📈 Seviye ve Sezonlar", "Mesaj ve ses XP'si, seviye rolleri, aylık sezon sıralaması ve ödüller."),
        ("💰 Ekonomi ve Oyunlar", "Cüzdan, market, takas, blackjack, rulet, çark ve daha fazlası."),
        ("🎫 Bilet ve ModMail", "Destek biletleri, özel mesajla yetkiliye ulaşma, kayıt ve doğrulama."),
        ("🌍 3 Dil", "Türkçe, Azərbaycanca ve English: bot her şeyi seçtiğin dilde yazar."),
        ("🧰 Tek Komutla Kurulum", "Hazır şablonlarla kanallar, roller ve sistemler dakikalar içinde hazır."),
    ]
    kartlar = "".join(f"<div class='kart'><h3>{a}</h3><p>{b}</p></div>" for a, b in ozellikler)
    durum = "🟢 Bot çevrimiçi" if kopru.bagli() else "🔴 Bot şu an çevrimdışı"
    govde = (f"<div class='hero'><h1>Sunucunu <span>güçlendir</span></h1>"
             f"<p>Moderasyon, seviye, ekonomi, bilet ve oyunlar tek botta. Hoş geldin mesajından korumaya her şeyi bu siteden kolayca ayarla.</p>"
             f"<div class='butonlar'><a class='btn' href='{e(davet_url())}'>➕ Botu Ekle</a><a class='btn ikinci' href='/giris'>🔑 Discord ile Giriş Yap</a></div>"
             f"<div class='istat'><div><b>{int(st.get('sunucu', 0))}</b>sunucu</div><div><b>{uyeler}</b>üye</div><div><b style='font-size:16px'>{durum}</b></div></div></div>"
             f"<div class='izgara'>{kartlar}</div>")
    return sayfa(istek, bot_bilgi()[0], govde, aciklama="Moderasyon, seviye, ekonomi ve daha fazlası tek botta.")


async def gizlilik(istek):
    govde = ("<h1>Gizlilik</h1><div class='kart'><p>Discord ile giriş yaptığında yalnızca <b>kullanıcı adını, avatarını ve üye olduğun sunucuların listesini</b> "
             "(hangi sunucuları yönetebildiğini göstermek için) okuruz. Mesajlarına, e-postana veya arkadaş listene erişmeyiz.</p>"
             "<p>Oturum bilgin sunucuda tutulur ve çıkış yaptığında silinir. Panelden yaptığın ayarlar sunucunun ayarı olarak botta saklanır.</p>"
             "<p>İzni istediğin zaman Discord > Ayarlar > Yetkili Uygulamalar bölümünden geri alabilirsin.</p></div>")
    return sayfa(istek, "Gizlilik", govde)


async def saglik(istek):
    return web.Response(text="ok")


async def giris(istek):
    if istek["oturum"]:
        raise web.HTTPFound("/sunucular")
    durum = secrets.token_urlsafe(16)
    url = "https://discord.com/oauth2/authorize?" + urlencode({
        "client_id": client_id(), "redirect_uri": BASE + "/cb", "response_type": "code",
        "scope": "identify guilds", "state": durum, "prompt": "none"})
    y = web.HTTPFound(url)
    cerez(y, "td_durum", durum, 600)
    return y


async def geri(istek):
    if istek.query.get("error"):
        return sayfa(istek, "Giriş iptal edildi", "<div class='hero'><h1>Giriş iptal edildi</h1><p>İzin vermeden panele girilemez.</p>"
                     "<div class='butonlar'><a class='btn' href='/giris'>Tekrar dene</a></div></div>")
    kod, durum = istek.query.get("code"), istek.query.get("state")
    if not kod or not durum or not hmac.compare_digest(durum, istek.cookies.get("td_durum", "")):
        raise web.HTTPFound("/giris")
    async with ClientSession(timeout=ClientTimeout(total=15)) as s:
        async with s.post("https://discord.com/api/oauth2/token", data={
                "client_id": client_id(), "client_secret": CSECRET, "grant_type": "authorization_code",
                "code": kod, "redirect_uri": BASE + "/cb"}) as r:
            tok = await r.json()
        if "access_token" not in tok:
            return sayfa(istek, "Hata", "<div class='hero'><h1>Giriş başarısız</h1><p>Lütfen tekrar dene.</p>"
                         "<div class='butonlar'><a class='btn' href='/giris'>Tekrar dene</a></div></div>")
        baslik = {"Authorization": "Bearer " + tok["access_token"]}
        async with s.get("https://discord.com/api/users/@me", headers=baslik) as r:
            kisi = await r.json()
        async with s.get("https://discord.com/api/users/@me/guilds", headers=baslik) as r:
            guilds = await r.json()
    if "id" not in kisi or not isinstance(guilds, list):
        raise web.HTTPFound("/giris")
    sid = secrets.token_urlsafe(32)
    simdi = time.time()
    for k in [k for k, v in OTURUM.items() if v["bit"] < simdi]:
        OTURUM.pop(k, None)
    OTURUM[sid] = {"uid": int(kisi["id"]), "ad": kisi.get("global_name") or kisi.get("username", "kullanıcı"),
                   "avatar": kisi.get("avatar"), "token": tok["access_token"], "guilds": guilds,
                   "bit": simdi + 3 * 86400, "guild_zaman": simdi}
    y = web.HTTPFound("/sunucular")
    cerez(y, "td_sid", sid, 3 * 86400)
    y.del_cookie("td_durum")
    return y


async def cikis(istek):
    OTURUM.pop(istek.cookies.get("td_sid", ""), None)
    y = web.HTTPFound("/")
    y.del_cookie("td_sid")
    return y


async def sunucular(istek):
    o = istek["oturum"]
    if not o:
        raise web.HTTPFound("/giris")
    if istek.query.get("yenile") and time.time() - o.get("guild_zaman", 0) > 20:
        try:
            async with ClientSession(timeout=ClientTimeout(total=15)) as s:
                async with s.get("https://discord.com/api/users/@me/guilds", headers={"Authorization": "Bearer " + o["token"]}) as r:
                    yeni = await r.json()
            if isinstance(yeni, list):
                o["guilds"], o["guild_zaman"] = yeni, time.time()
        except Exception:
            pass
    yonetilen = [x for x in o["guilds"] if yonetebilir_perm(x)]
    try:
        botlu = set((await kopru.cagir("botlu", ids=[x["id"] for x in yonetilen]))["botlu"])
        cevrimici = True
    except KopruYok:
        botlu, cevrimici = set(), False
    yonetilen.sort(key=lambda x: (x["id"] not in botlu, x["name"].lower()))
    kartlar = []
    for x in yonetilen:
        ic = sunucu_ikon(x)
        ikon = f"<img src='{e(ic)}' alt=''>" if ic else e(x["name"][:1].upper())
        if x["id"] in botlu:
            dugme = f"<a class='btn kucuk' href='/s/{e(x['id'])}'>⚙️ Yönet</a>"
        elif cevrimici:
            dugme = f"<a class='btn kucuk yesil' href='{e(davet_url(x['id']))}'>➕ Botu Ekle</a>"
        else:
            dugme = "<span class='ipucu'>Bot çevrimdışı</span>"
        kartlar.append(f"<div class='kart'><div class='sunucu'><div class='ikon'>{ikon}</div><div style='min-width:0'>"
                       f"<div class='ad'>{e(x['name'])}</div><div class='alt'>{dugme}</div></div></div></div>")
    uyari = "" if cevrimici else "<div class='bildirim hata'>Bot şu an çevrimdışı olduğu için hangi sunucularda olduğu gösterilemiyor.</div>"
    bos = "<p class='ipucu'>Yönetebildiğin (Sunucuyu Yönet yetkin olan) sunucu bulunamadı.</p>"
    govde = (f"<h1>Sunucuların</h1>{uyari}<p class='ipucu'>Merhaba <b>{e(o['ad'])}</b>! Yönetmek istediğin sunucuyu seç. "
             f"Botun olmayan sunucuları buradan ekleyebilirsin. <a href='/sunucular?yenile=1'>Listeyi yenile</a></p>"
             f"<div class='izgara'>{''.join(kartlar) or bos}</div>")
    return sayfa(istek, "Sunucuların", govde)


async def sunucu_paneli(istek):
    o = istek["oturum"]
    if not o:
        raise web.HTTPFound("/giris")
    gid = istek.match_info["gid"]
    if not gid.isdigit() or not any(x["id"] == gid and yonetebilir_perm(x) for x in o["guilds"]):
        raise web.HTTPFound("/sunucular")
    csrf = csrf_uret(o["sid"])
    sekme = istek.query.get("t", "genel")
    if sekme not in {k for k, _ in SEKMELER}:
        sekme = "genel"
    if istek.method == "POST":
        v = await istek.post()
        if not hmac.compare_digest(str(v.get("csrf", "")), csrf):
            raise web.HTTPForbidden(text="CSRF")
        if hiz_sinir(o):
            raise web.HTTPFound(f"/s/{gid}?t={sekme}&m=sinir")
        form = {str(k)[:40]: str(x)[:6000] for k, x in list(v.items())[:80] if k != "csrf"}
        bolum = str(form.pop("bolum", ""))[:20]
        r = await kopru.cagir("kaydet", uid=o["uid"], gid=gid, bolum=bolum, form=form)
        if r.get("hata") == "yetki":
            raise web.HTTPFound("/sunucular")
        sonuc = r.get("sonuc") or ("sinir" if r.get("hata") == "sinir" else "hata")
        donus = r.get("donus") if r.get("donus") in {k for k, _ in SEKMELER} else sekme
        raise web.HTTPFound(f"/s/{gid}?t={donus}&m={sonuc}")
    v = await kopru.cagir("panel_ac", uid=o["uid"], gid=gid)
    if v.get("hata") == "yetki":
        raise web.HTTPFound("/sunucular")
    if v.get("hata"):
        raise web.HTTPFound(f"/sunucular")
    g = v["g"]
    sekmeler = "".join(f"<a href='/s/{gid}?t={k}' class='{'aktif' if k == sekme else ''}'>{et}</a>" for k, et in SEKMELER)
    if sekme == "kurallar":
        form = sekme_kurallar(v, csrf)
    else:
        icerik = {"genel": sekme_genel, "karsilama": sekme_karsilama, "koruma": sekme_koruma,
                  "seviye": sekme_seviye, "sezon": sekme_sezon}[sekme]
        test = ""
        if sekme == "karsilama":
            test = (f"<form method='post' style='display:inline'><input type='hidden' name='csrf' value='{csrf}'>"
                    f"<input type='hidden' name='bolum' value='hg_test'><button class='btn ikinci'>🧪 Test mesajı gönder</button></form>")
        form = (f"<form method='post'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='bolum' value='{sekme}'>"
                f"{icerik(v)}<p><button class='btn yesil'>💾 Kaydet</button> {test}</p></form>")
    ic = (f"<img src='{e(g['ikon'])}' alt='' style='width:44px;height:44px;border-radius:50%;vertical-align:middle;margin-right:10px'>"
          if g.get("ikon") else "")
    govde = f"<p><a href='/sunucular'>← Sunucularım</a></p><h1>{ic}{e(g['ad'])}</h1><div class='sekmeler'>{sekmeler}</div>{form}"
    return sayfa(istek, g["ad"] + " paneli", govde, mesaj=istek.query.get("m"),
                 script=ONIZLE_JS if sekme == "karsilama" else "",
                 govde_oznitelik=f" data-sunucu='{e(g['ad'])}' data-sayi='{int(g['uye'])}'")


# ----------------------------------------------------------------------
# Bot köprüsü (WebSocket)
# ----------------------------------------------------------------------
async def bot_ws(istek):
    gelen = istek.headers.get("Authorization", "")
    if not ANAHTAR or not hmac.compare_digest(gelen, "Bearer " + ANAHTAR):
        raise web.HTTPUnauthorized()
    ws = web.WebSocketResponse(heartbeat=30, max_msg_size=2 ** 20)
    await ws.prepare(istek)
    eski = kopru.ws
    kopru.ws = ws
    kopru.stat_zaman = 0.0
    if eski is not None and not eski.closed:
        await eski.close()
    print("bot bağlandı")
    try:
        async for m in ws:
            if m.type != WSMsgType.TEXT:
                continue
            try:
                veri = json.loads(m.data)
            except ValueError:
                continue
            g = kopru.bekleyen.get(veri.get("id"))
            if g is not None and not g.done():
                g.set_result(veri)
    finally:
        if kopru.ws is ws:
            kopru.ws = None
            for g in list(kopru.bekleyen.values()):
                if not g.done():
                    g.set_exception(KopruYok())
        print("bot bağlantısı koptu")
    return ws


def uygulama_olustur():
    app = web.Application(middlewares=[ara], client_max_size=64 * 1024)
    app.add_routes([web.get("/", ana), web.get("/gizlilik", gizlilik), web.get("/saglik", saglik),
                    web.get("/giris", giris), web.get("/cb", geri), web.get("/cikis", cikis),
                    web.get("/sunucular", sunucular), web.get("/s/{gid}", sunucu_paneli),
                    web.post("/s/{gid}", sunucu_paneli), web.get("/bot-ws", bot_ws)])
    return app


def eksikler():
    e_ = []
    if not CSECRET:
        e_.append("DISCORD_CLIENT_SECRET")
    if not BASE:
        e_.append("WEB_BASE_URL")
    if len(ANAHTAR) < 16:
        e_.append("PANEL_ANAHTARI (en az 16 karakter)")
    return e_


if __name__ == "__main__":
    eksik = eksikler()
    if eksik:
        sys.exit("Eksik ayar: " + ", ".join(eksik))
    port = int(os.getenv("PORT") or 8080)
    print(f"Site açılıyor: {BASE} (port {port})")
    web.run_app(uygulama_olustur(), host="0.0.0.0", port=port, print=None)
