#!/usr/bin/env bash
# bootstrap.sh — 3x-ui + свежий Xray + подбор SNI + готовый VLESS/REALITY inbound.
# Запуск:  bash bootstrap.sh
# Переменные (необязательно):
#   XRAY_VERSION=v26.5.9
#   SNI_SCRIPT_URL=https://.../reality-best.py   (если reality-best.py нет рядом)
#   CLIENTS=1                                    (сколько клиентов создать)
#   FALLBACK_SNI=github.com                      (если поиск SNI ничего не нашёл)
set -euo pipefail

XRAY_VERSION="${XRAY_VERSION:-v26.5.9}"
SNI_SCRIPT_URL="${SNI_SCRIPT_URL:-}"
CLIENTS="${CLIENTS:-1}"
FALLBACK_SNI="${FALLBACK_SNI:-github.com}"
WORK=/tmp/xray-update
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT=/root/vpn-links.txt

[ "$(id -u)" -eq 0 ] || { echo "Нужен root"; exit 1; }

case "$(uname -m)" in
  x86_64)  ZIP="Xray-linux-64.zip";        BIN="xray-linux-amd64" ;;
  aarch64) ZIP="Xray-linux-arm64-v8a.zip"; BIN="xray-linux-arm64" ;;
  *) echo "Неподдерживаемая архитектура: $(uname -m)"; exit 1 ;;
esac

echo "==> Пакеты"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl wget unzip python3 dnsutils openssl iproute2 ca-certificates

echo "==> Установка 3x-ui"
printf 'n\n' | bash <(curl -Ls https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh) \
  | tee /root/3x-ui-install.log

echo "==> Свои логин/пароль/порт/путь панели"
PANEL_USER="u$(openssl rand -hex 4)"
PANEL_PASS="$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)"
PANEL_PORT="$(shuf -i 20000-60000 -n 1)"
PANEL_BASE="/$(openssl rand -hex 6)/"
/usr/local/x-ui/x-ui setting -username "$PANEL_USER" -password "$PANEL_PASS" \
  -port "$PANEL_PORT" -webBasePath "$PANEL_BASE"
systemctl restart x-ui

echo "==> Обновление Xray до ${XRAY_VERSION}"
rm -rf "$WORK" && mkdir -p "$WORK"
wget -q -O "$WORK/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${ZIP}"
unzip -o -q "$WORK/xray.zip" -d "$WORK"
XDIR=/usr/local/x-ui/bin
systemctl stop x-ui
[ -f "$XDIR/$BIN" ] && cp "$XDIR/$BIN" "$XDIR/$BIN.backup"
install -m 755 "$WORK/xray" "$XDIR/$BIN"
systemctl start x-ui
"$XDIR/$BIN" version | head -n1
ln -sf "$XDIR/$BIN" /usr/local/bin/xray

echo "==> Поиск лучшего SNI (несколько минут)"
SNI_PY="$HERE/reality-best.py"
if [ ! -f "$SNI_PY" ]; then
  [ -n "$SNI_SCRIPT_URL" ] || { echo "Нет reality-best.py рядом и не задан SNI_SCRIPT_URL"; exit 1; }
  curl -fsSL "$SNI_SCRIPT_URL" -o /root/reality-best.py
  SNI_PY=/root/reality-best.py
fi
python3 "$SNI_PY" | tee /root/sni-result.txt || true
SNI="$(awk '/^serverNames:/{print $2; exit}' /root/sni-result.txt 2>/dev/null || true)"
if [ -z "$SNI" ]; then
  echo "SNI не найден, использую $FALLBACK_SNI"
  SNI="$FALLBACK_SNI"
fi
echo "SNI: $SNI"

echo "==> Создание inbound VLESS+REALITY :443"
SERVER_IP="$(curl -4fsS --max-time 5 https://api.ipify.org 2>/dev/null || ip -4 route get 1.1.1.1 | sed -n 's/.*src \([0-9.]*\).*/\1/p')"

for i in $(seq 1 30); do
  curl -s -o /dev/null "http://127.0.0.1:${PANEL_PORT}${PANEL_BASE}" && break
  sleep 1
done

export PANEL_USER PANEL_PASS PANEL_PORT PANEL_BASE SNI SERVER_IP CLIENTS OUT
python3 - <<'PY'
import json, os, re, secrets, subprocess, uuid
import urllib.request, urllib.parse, http.cookiejar

E = os.environ
base = f"http://127.0.0.1:{E['PANEL_PORT']}{E['PANEL_BASE']}"
sni, ip = E["SNI"], E["SERVER_IP"]

# ключи REALITY (новые для каждого сервера)
out = subprocess.check_output(["xray", "x25519"], text=True)
priv = re.search(r"Private\s?Key:\s*(\S+)", out, re.I).group(1)
pub = re.search(r"Public\s?Key\)?:\s*(\S+)", out, re.I).group(1)
sids = [secrets.token_hex(n) for n in (2, 3, 4, 6, 8)]
spx = "/" + secrets.token_urlsafe(12)

clients = [{"id": str(uuid.uuid4()), "flow": "xtls-rprx-vision", "email": f"user{i+1}",
            "enable": True, "limitIp": 0, "totalGB": 0, "expiryTime": 0,
            "tgId": "", "subId": secrets.token_hex(8), "comment": "", "reset": 0}
           for i in range(int(E["CLIENTS"]))]

settings = {"clients": clients, "decryption": "none", "encryption": "none",
            "testseed": [900, 500, 900, 256]}
stream = {"network": "tcp", "security": "reality", "externalProxy": [],
          "realitySettings": {"show": False, "xver": 0, "target": f"{sni}:443",
                              "serverNames": [sni], "privateKey": priv,
                              "minClientVer": "", "maxClientVer": "", "maxTimediff": 0,
                              "shortIds": sids, "mldsa65Seed": "",
                              "settings": {"publicKey": pub, "fingerprint": "chrome",
                                           "serverName": "", "spiderX": spx,
                                           "mldsa65Verify": ""}},
          "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}}}
sniffing = {"enabled": False, "destOverride": ["http", "tls", "quic", "fakedns"],
            "metadataOnly": False, "routeOnly": False}

op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def post(path, data):
    req = urllib.request.Request(base + path, urllib.parse.urlencode(data).encode())
    r = json.load(op.open(req, timeout=20))
    if not r.get("success"):
        raise SystemExit(f"API {path} failed: {r}")
    return r

post("login", {"username": E["PANEL_USER"], "password": E["PANEL_PASS"]})
post("panel/api/inbounds/add", {
    "up": 0, "down": 0, "total": 0, "remark": "reality-443", "enable": "true",
    "expiryTime": 0, "listen": "", "port": 443, "protocol": "vless",
    "settings": json.dumps(settings), "streamSettings": json.dumps(stream),
    "sniffing": json.dumps(sniffing)})

lines = [f"Панель: http://{ip}:{E['PANEL_PORT']}{E['PANEL_BASE']}",
         f"Логин: {E['PANEL_USER']}", f"Пароль: {E['PANEL_PASS']}", f"SNI: {sni}", ""]
for c in clients:
    q = urllib.parse.urlencode({"type": "tcp", "security": "reality", "pbk": pub,
        "fp": "chrome", "sni": sni, "sid": sids[-1], "spx": spx,
        "flow": "xtls-rprx-vision", "encryption": "none"})
    lines.append(f"vless://{c['id']}@{ip}:443?{q}#{ip}-{c['email']}")
open(E["OUT"], "w").write("\n".join(lines) + "\n")
os.chmod(E["OUT"], 0o600)
PY

echo
echo "================ ГОТОВО ================"
cat "$OUT"
echo "========================================"
echo "Всё сохранено в $OUT (права 600)."
