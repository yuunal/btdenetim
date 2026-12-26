"""HTTPS acma/kapama, yonlendirme, yetki ve guncelleme hazirlik durumu. Gerekli: pip install cryptography"""
import http.client, importlib.util, io, json, os, re, socket, ssl, subprocess, sys, tempfile, time
from unittest import mock
kok = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); betik = os.path.join(kok, "bt_denetim.py")
veri = tempfile.mkdtemp(); port = 18098; os.environ["BT_VERI"] = veri

# 1) Surum yayinda ama kurulum dosyasi yokken guncelleme onerilmez
sp = importlib.util.spec_from_file_location("bt", betik); bt = importlib.util.module_from_spec(sp); sp.loader.exec_module(bt)
def durum(ekler, tag="v99.0.0"):
    d = json.dumps({"tag_name": tag, "assets": ekler}).encode()
    with mock.patch.dict(os.environ, BT_GITHUB_REPO="a/b"), mock.patch("urllib.request.urlopen", lambda *a, **k: io.BytesIO(d)):
        return bt.guncelleme_kontrol(True)
e = "BT-Denetim-Kurulum-99.0.0.exe"; ek = lambda ad, st="uploaded": {"name": ad, "state": st, "browser_download_url": "https://github.com/x/" + ad}
for ekler, yeni, haz in (([], False, True), ([ek(e)], False, True), ([ek(e), ek(e + ".sha256", "starter")], False, True), ([ek(e), ek(e + ".sha256")], True, False)):
    r = durum(ekler); assert (r["yeni"], r["hazirlaniyor"]) == (yeni, haz), (ekler, r)
r = durum([], "v" + bt.VERSION); assert not r["yeni"] and not r["hazirlaniyor"], r

# 2) HTTPS
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]
except OSError: ip = socket.gethostbyname(socket.gethostname())
finally: s.close()
def baslat():
    p = subprocess.Popen([sys.executable, betik, "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        time.sleep(.5)
        try: socket.create_connection((ip, port), 2).close(); return p
        except OSError: pass
    p.kill(); raise SystemExit("Sunucu acilmadi")
def istek(yol, d=None, cerez="", ctx=None, h=ip):
    c = http.client.HTTPSConnection(h, port, timeout=20, context=ctx) if ctx else http.client.HTTPConnection(h, port, timeout=20)
    b = {"Cookie": cerez}
    if d is not None: b["Content-Type"] = "application/json"
    c.request("GET" if d is None else "POST", yol, None if d is None else json.dumps(d), b); r = c.getresponse(); g = r.read(); c.close()
    return r.status, r.headers, g
def giris(ctx=None, h=ip, yol="/api/giris"):
    k, b, g = istek(yol, {"ad": "test", "tam_ad": "Test", "parola": "Deneme-12345"}, ctx=ctx, h=h); assert k == 200, (k, g)
    c = b["Set-Cookie"]; assert ("Secure" in c) == bool(ctx), c; return c.split(";")[0]
def ca_ctx(b): return ssl.create_default_context(cadata=b.decode())
p = baslat()
try:
    c = giris(yol="/api/kurulum")
    assert istek("/api/sistem")[0] == 401 and istek("/api/sertifika")[0] == 401
    assert istek("/api/https_ayar", {"ac": True})[0] == 401
    istek("/api/kullanici", {"ad": "den", "tam_ad": "D", "rol": "Denetçi", "parola": "Deneme-12345"}, c)
    assert not json.loads(istek("/api/sistem", cerez=c)[2])["https"]
    k, _, g = istek("/api/https_ayar", {"ac": True}, c); assert k == 200, g
    k, b, _ = istek("/x?y=1"); assert k == 302 and b["Location"] == f"https://{ip}:{port}/x?y=1", (k, b["Location"])
    assert istek("/api/giris", {"ad": "test", "parola": "Deneme-12345"})[0] == 403, "parola sifresiz kabul edildi"
    assert istek("/api/oturum", h="127.0.0.1")[0] == 200, "localhost kurtarma kapali"
    assert istek("/api/data", cerez=c, h="127.0.0.1")[0] == 401, "eski oturum kapanmadi"
    gevsek = ssl._create_unverified_context(); c = giris(gevsek)
    ca = istek("/api/sertifika", cerez=c, ctx=gevsek)[2]; assert b"PRIVATE" not in ca and ca.count(b"BEGIN CERT") == 1
    guven = ca_ctx(ca); c = giris(guven); assert istek("/api/data", cerez=c, ctx=guven)[0] == 200
    b = json.loads(istek("/api/sistem", cerez=c, ctx=guven)[2]); assert b["https"] and ip in b["adlar"] and b["bitis"], b
    bos = [socket.create_connection((ip, port)) for _ in range(20)]  # bos baglantilar sunucuyu kilitlemesin
    assert istek("/api/oturum", ctx=guven)[0] == 200; [x.close() for x in bos]
    p.kill(); p.wait(); p = baslat()
    assert istek("/api/oturum", ctx=guven)[0] == 200, "yeniden baslayinca HTTPS kapandi"
    k, _, g = istek("/api/https_ayar", {"ac": True, "yenile": True}, c, guven); assert k == 200, g
    try: istek("/api/oturum", ctx=guven); raise SystemExit("eski sertifika hala kullaniliyor")
    except ssl.SSLError: pass
    c = giris(h="127.0.0.1"); k, _, g = istek("/api/https_ayar", {"ac": False}, c, h="127.0.0.1"); assert k == 200, g
    c = giris(); assert istek("/api/data", cerez=c)[0] == 200, "HTTPS kapaninca giris bozuldu"
    k, b, _ = istek("/api/giris", {"ad": "den", "parola": "Deneme-12345"}); c = b["Set-Cookie"].split(";")[0]
    istek("/api/parola", {"eski": "Deneme-12345", "yeni": "Deneme-54321"}, c)
    assert istek("/api/https_ayar", {"ac": True}, c)[0] == 403 and istek("/api/sistem", cerez=c)[0] != 200, "denetci HTTPS ayarina eristi"
    print("OK, HTTPS ve guncelleme durumu")
finally: p.kill()
