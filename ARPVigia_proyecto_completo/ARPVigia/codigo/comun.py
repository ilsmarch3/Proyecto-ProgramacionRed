"""Utilidades comunes: validación de datos y codificación de mensajes (JSON por línea)."""
import datetime
import ipaddress
import json
import re

RE_MAC = re.compile(r'^([0-9a-f]{2}:){5}[0-9a-f]{2}$')


def ahora():
    return datetime.datetime.now().isoformat(timespec='seconds')


def mac_valida(mac):
    return isinstance(mac, str) and RE_MAC.match(mac.lower()) is not None


def ip_valida(ip):
    try:
        ipaddress.IPv4Address(ip)
        return True
    except (ValueError, TypeError):
        return False


def codificar(msg):
    """Un mensaje = un objeto JSON terminado en salto de línea."""
    return (json.dumps(msg, ensure_ascii=False) + '\n').encode('utf-8')


def decodificar(linea):
    msg = json.loads(linea.decode('utf-8').strip())
    if not isinstance(msg, dict):
        raise ValueError('el mensaje debe ser un objeto JSON')
    return msg
