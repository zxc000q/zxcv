#!/usr/bin/env bash
# bootstrap.sh — 3x-ui + свежий Xray + подбор SNI + готовый VLESS/REALITY inbound.
#   bash bootstrap.sh            полная установка
#   bash bootstrap.sh inbound    только создать inbound (3x-ui уже стоит)
# Переменные (необязательно):
#   XRAY_VERSION=v26.5.9   SNI_SCRIPT_URL=...   CLIENTS=1   FALLBACK_SNI=github.com
#   PANEL_PORT / PANEL_BASE / PANEL_USER / PANEL_PASS  (если меняли настройки панели)
#   UPSTREAM_PROXY=http://user:pass@host:port  (весь трафик inbound пойдёт через этот прокси; socks5:// тоже можно)
#   bash bootstrap.sh upstream   только применить UPSTREAM_PROXY на уже настроенном сервере
set -Eeuo pipefail
trap 'echo "!! ОШИБКА: строка $LINENO: $BASH_COMMAND" >&2' ERR

XRAY_VERSION="${XRAY_VERSION:-v26.5.9}"
SNI_SCRIPT_URL="${SNI_SCRIPT_URL:-}"
CLIENTS="${CLIENTS:-1}"
FALLBACK_SNI="${FALLBACK_SNI:-github.com}"
WORK=/tmp/xray-update
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT=/root/vpn-links.txt
ENVF=/etc/x-ui/install-result.env

[ "$(id -u)" -eq 0 ] || { echo "Нужен root"; exit 1; }

create_inbound() {
  echo "==> Создание inbound VLESS+REALITY :443"
  [ -f "$ENVF" ] && source "$ENVF"
  PANEL_PORT="${PANEL_PORT:-${XUI_PANEL_PORT:-}}"
  PANEL_USER="${PANEL_USER:-${XUI_USERNAME:-}}"
  PANEL_PASS="${PANEL_PASS:-${XUI_PASSWORD:-}}"
  API_TOKEN="${XUI_API_TOKEN:-}"
  local b="${PANEL_BASE:-${XUI_WEB_BASE_PATH:-}}"
  b="${b#/}"; b="${b%/}"
  if [ -n "$b" ]; then PANEL_BASE="/$b/"; else PANEL_BASE="/"; fi
  [ -n "$PANEL_PORT" ] && [ -n "$API_TOKEN" ] || { echo "Нет данных панели/токена в $ENVF"; exit 1; }

  SNI="$(awk '/^serverNames:/{print $2; exit}' /root/sni-result.txt 2>/dev/null || true)"
  if [ -z "$SNI" ]; then echo "SNI не найден, использую $FALLBACK_SNI"; SNI="$FALLBACK_SNI"; fi
  echo "SNI: $SNI"

  SERVER_IP="$(curl -4fsS --max-time 5 https://api.ipify.org 2>/dev/null || ip -4 route get 1.1.1.1 | sed -n 's/.*src \([0-9.]*\).*/\1/p')"

  for i in $(seq 1 30); do
    curl -s -o /dev/null "http://127.0.0.1:${PANEL_PORT}${PANEL_BASE}" && break
    sleep 1
  done

  export PANEL_USER PANEL_PASS PANEL_PORT PANEL_BASE API_TOKEN SNI SERVER_IP CLIENTS OUT
  python3 - <<'PY'
import json, os, re, secrets, subprocess, uuid
import urllib.request, urllib.parse, urllib.error

E = os.environ
base = f"http://127.0.0.1:{E['PANEL_PORT']}{E['PANEL_BASE']}"
sni, ip = E["SNI"], E["SERVER_IP"]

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

data = {"up": 0, "down": 0, "total": 0, "remark": "reality-443", "enable": "true",
        "expiryTime": 0, "listen": "", "port": 443, "protocol": "vless",
        "tag": "in-443-tcp",
        "settings": json.dumps(settings), "streamSettings": json.dumps(stream),
        "sniffing": json.dumps(sniffing)}
req = urllib.request.Request(base + "panel/api/inbounds/add",
                             urllib.parse.urlencode(data).encode(),
                             {"Authorization": "Bearer " + E["API_TOKEN"],
                              "Accept": "application/json"})
try:
    body = urllib.request.urlopen(req, timeout=30).read().decode()
except urllib.error.HTTPError as e:
    raise SystemExit(f"API error {e.code}: {e.read().decode()[:500]}")
r = json.loads(body)
if not r.get("success"):
    raise SystemExit(f"API отказал: {body[:500]}")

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
}

apply_upstream() {
  [ -n "${UPSTREAM_PROXY:-}" ] || return 0
  echo "==> Маршрутизация inbound через апстрим-прокси"
  export UPSTREAM_PROXY UPSTREAM_TAG="${UPSTREAM_TAG:-upstream}" INBOUND_TAG="${INBOUND_TAG:-in-443-tcp}"
  systemctl stop x-ui
  cp /etc/x-ui/x-ui.db /etc/x-ui/x-ui.db.bak-upstream
  python3 - <<'PY'
import json, os, sqlite3
from urllib.parse import urlparse, unquote

u = urlparse(os.environ["UPSTREAM_PROXY"])
tag, inbound = os.environ["UPSTREAM_TAG"], os.environ["INBOUND_TAG"]
proto = "socks" if u.scheme.startswith("socks") else "http"
srv = {"address": u.hostname, "port": u.port}
if u.username:
    srv["users"] = [{"user": unquote(u.username), "pass": unquote(u.password or "")}]

DEFAULT = {
  "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning"},
  "api": {"tag": "api", "services": ["HandlerService", "LoggerService", "StatsService"]},
  "inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789,
                "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
  "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}],
  "policy": {"levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}},
             "system": {"statsInboundDownlink": True, "statsInboundUplink": True}},
  "routing": {"domainStrategy": "AsIs", "rules": [
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
      {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]},
      {"type": "field", "outboundTag": "blocked", "protocol": ["bittorrent"]}]},
  "stats": {}}

db = sqlite3.connect("/etc/x-ui/x-ui.db")
row = db.execute("select value from settings where key='xrayTemplateConfig'").fetchone()
cfg = json.loads(row[0]) if row and row[0] else DEFAULT

cfg["outbounds"] = [o for o in cfg.get("outbounds", []) if o.get("tag") != tag]
cfg["outbounds"].append({"tag": tag, "protocol": proto, "settings": {"servers": [srv]}})

rules = cfg.setdefault("routing", {}).setdefault("rules", [])
rules[:] = [r for r in rules if not (r.get("outboundTag") == tag and r.get("inboundTag") == [inbound])]
pos = 0
for i, r in enumerate(rules):
    if "api" in (r.get("inboundTag") or []):
        pos = i + 1
rules.insert(pos, {"type": "field", "inboundTag": [inbound], "outboundTag": tag})

val = json.dumps(cfg, indent=2)
if row:
    db.execute("update settings set value=? where key='xrayTemplateConfig'", (val,))
else:
    db.execute("insert into settings(key, value) values('xrayTemplateConfig', ?)", (val,))
db.commit()
print(f"outbound '{tag}' ({proto} {u.hostname}:{u.port}) + правило {inbound} -> {tag}")
PY
  systemctl start x-ui
  sleep 4
  if pgrep -f 'bin/xray-linux' >/dev/null; then
    echo "OK: Xray запущен, трафик inbound идёт через ${UPSTREAM_PROXY##*@}"
  else
    echo "!! Xray не запустился — откатываю настройки"
    systemctl stop x-ui
    cp /etc/x-ui/x-ui.db.bak-upstream /etc/x-ui/x-ui.db
    systemctl start x-ui
    return 1
  fi
}

if [ "${1:-}" = "inbound" ]; then create_inbound; exit 0; fi
if [ "${1:-}" = "upstream" ]; then apply_upstream; exit 0; fi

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

echo "==> Обновление Xray до ${XRAY_VERSION}"
rm -rf "$WORK" && mkdir -p "$WORK"
wget -q -O "$WORK/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${ZIP}"
unzip -o -q "$WORK/xray.zip" -d "$WORK"
XDIR=/usr/local/x-ui/bin
systemctl stop x-ui
[ -f "$XDIR/$BIN" ] && cp "$XDIR/$BIN" "$XDIR/$BIN.backup"
install -m 755 "$WORK/xray" "$XDIR/$BIN"
systemctl start x-ui
"$XDIR/$BIN" version | head -n1 || true
ln -sf "$XDIR/$BIN" /usr/local/bin/xray

echo "==> Поиск лучшего SNI (несколько минут)"
SNI_PY="$HERE/reality-best.py"
if [ ! -f "$SNI_PY" ]; then
  [ -n "$SNI_SCRIPT_URL" ] || { echo "Нет reality-best.py рядом и не задан SNI_SCRIPT_URL"; exit 1; }
  curl -fsSL "$SNI_SCRIPT_URL" -o /root/reality-best.py
  SNI_PY=/root/reality-best.py
fi
python3 "$SNI_PY" | tee /root/sni-result.txt || true

create_inbound
apply_upstream
