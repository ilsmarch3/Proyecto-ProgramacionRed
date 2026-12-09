#!/usr/bin/env bash
# Envía un aviso a Telegram. Lo invoca el servidor (nucleo.py) cada vez que hay una alerta o un error.
#
# Uso:  ./notificar_telegram.sh TIPO IP MAC GRAVEDAD "DETALLE"
#       ./notificar_telegram.sh --prueba          (manda un mensaje de prueba)
#
# Credenciales (no las pongas en el código ni en Git). Se leen de variables de entorno o del archivo
# ~/.arpvigia_telegram (o el que indique ARPVIGIA_TELEGRAM_CONF), con permisos 600 y este contenido:
#   TELEGRAM_TOKEN="123456:ABC..."
#   TELEGRAM_CHAT_ID="123456789"
set -u

CONF="${ARPVIGIA_TELEGRAM_CONF:-$HOME/.arpvigia_telegram}"
if [ -f "$CONF" ]; then
    # shellcheck disable=SC1090
    . "$CONF"
fi
: "${TELEGRAM_TOKEN:?falta TELEGRAM_TOKEN (variable o archivo $CONF)}"
: "${TELEGRAM_CHAT_ID:?falta TELEGRAM_CHAT_ID (variable o archivo $CONF)}"
API="${TELEGRAM_API:-https://api.telegram.org}"

if [ "${1:-}" = "--prueba" ]; then
    TIPO="PRUEBA"; IP="-"; MAC="-"; GRAVEDAD="baja"; DETALLE="Mensaje de prueba de ARPVigía"
else
    TIPO="${1:-DESCONOCIDO}"; IP="${2:--}"; MAC="${3:--}"; GRAVEDAD="${4:-media}"; DETALLE="${5:-}"
fi
[ -z "$IP" ] && IP="-"
[ -z "$MAC" ] && MAC="-"

case "$GRAVEDAD" in
    alta)  ICONO="🚨" ;;
    media) ICONO="⚠️" ;;
    *)     ICONO="ℹ️" ;;
esac

MENSAJE="$ICONO ARPVigía: $TIPO (gravedad $GRAVEDAD)
IP: $IP
MAC: $MAC
Detalle: $DETALLE
Equipo: $(hostname) · $(date '+%Y-%m-%d %H:%M:%S')"

# La URL (que contiene el token) se pasa a curl por stdin para que no aparezca en `ps`.
RESPUESTA=$(printf 'url = "%s/bot%s/sendMessage"\n' "$API" "$TELEGRAM_TOKEN" |
    curl -sS --max-time 10 -K - -X POST \
        --data-urlencode "chat_id=$TELEGRAM_CHAT_ID" \
        --data-urlencode "text=$MENSAJE") || { echo "error: no se pudo contactar a Telegram" >&2; exit 1; }

case "$RESPUESTA" in
    *'"ok":true'*) exit 0 ;;
    *) echo "error: Telegram rechazó el mensaje: $RESPUESTA" >&2; exit 1 ;;
esac
