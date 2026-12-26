"""Hizli duman testi: dosya derlenir, sunucu acilir, /api/oturum surum dondurur, ana sayfa gelir."""
import json, os, re, subprocess, sys, tempfile, time, urllib.request
kok = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
betik = os.path.join(kok, "bt_denetim.py")
src = open(betik, encoding="utf-8").read()
import ast; ast.parse(src)
surum = re.search(r'^VERSION = "(.+)"', src, re.M).group(1)
port = 18099; veri = tempfile.mkdtemp()
env = dict(os.environ, BT_VERI=veri)
p = subprocess.Popen([sys.executable, betik, "--port", str(port), "--host", "127.0.0.1"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(30):
        time.sleep(1)
        try:
            r = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/oturum", timeout=3)); break
        except Exception: pass
    else: raise SystemExit("Sunucu acilmadi")
    assert r["surum"] == surum, r
    assert r["durum"] == "kurulum", r
    html = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3).read().decode()
    assert 'id="marka"' in html and "Check-up ve Denetim Paneli" in html
    print("OK, surum", surum)
finally:
    p.kill()
