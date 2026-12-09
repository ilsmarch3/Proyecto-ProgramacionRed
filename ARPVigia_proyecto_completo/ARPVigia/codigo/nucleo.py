"""Motor de detección y gestión de alertas (proceso 2.0, 3.0 y 4.0 del DFD)."""
import json
import os
import random
import subprocess
import threading
import time
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from comun import codificar

SOLICITUD_VIGENTE_S = 5      # una respuesta cuenta como "solicitada" si hubo petición reciente
ANTIREPETICION_S = 30        # no repetir la misma alerta en este intervalo


class ConexionSensor:
    """Un sensor conectado por TCP. Varios hilos pueden escribirle, por eso el candado."""

    def __init__(self, sensor_id, sock):
        self.id = sensor_id
        self.sock = sock
        self.lock = threading.Lock()
        self.pendientes = {}     # ip -> {'evt': Event, 'macs': [...]} sondeos en curso

    def enviar(self, msg):
        with self.lock:
            self.sock.sendall(codificar(msg))


class Motor:
    def __init__(self, bd, trabajadores=8):
        self.bd = bd
        self.sensores = {}
        self.l_sens = threading.Lock()
        self.l_est = threading.Lock()       # protege los diccionarios de estado siguientes
        self.ultimo_req = {}                # ip destino -> hora de la última solicitud vista
        self.no_solicitadas = {}            # ip -> deque de horas de respuestas no solicitadas
        self.verificando = set()
        self.recientes = {}
        self.pool = ThreadPoolExecutor(max_workers=trabajadores)
        self.avisar_sensor_caido = False      # se activa con --avisar-sensor-caido

    # ---------- sensores ----------
    def registrar_sensor(self, conn):
        with self.l_sens:
            self.sensores[conn.id] = conn
        print(f'[+] sensor {conn.id} conectado')

    def quitar_sensor(self, conn):
        with self.l_sens:
            if self.sensores.get(conn.id) is conn:
                del self.sensores[conn.id]
        for slot in list(conn.pendientes.values()):   # liberar sondeos que quedaron esperando
            slot['evt'].set()
        print(f'[-] sensor {conn.id} desconectado')
        if self.avisar_sensor_caido:
            self.pool.submit(self.alerta, 'SENSOR_CAIDO', None, None, 'media', f'el sensor {conn.id[:64]} se desconectó')

    def num_sensores(self):
        with self.l_sens:
            return len(self.sensores)

    def resolver_sondeo(self, conn, msg):
        slot = conn.pendientes.get(msg.get('ip'))
        if slot is not None:
            slot['macs'] = [m.lower() for m in msg.get('macs', [])]
            slot['evt'].set()

    # ---------- entrada de eventos ----------
    def encolar(self, ev):
        self.pool.submit(self._seguro, ev)

    def _seguro(self, ev):
        try:
            self.procesar_evento(ev)
        except Exception as exc:           # un evento defectuoso no debe tumbar al servidor
            print(f'[!] error procesando evento: {exc!r}')

    # ---------- verificación activa (F3 en el sensor, orden desde aquí) ----------
    def verificar(self, ip, espera):
        """Devuelve (estado, macs). estado: 'ok', 'sin_sensor' u 'ocupado'."""
        with self.l_est:
            if ip in self.verificando:
                return 'ocupado', None
            self.verificando.add(ip)
        try:
            with self.l_sens:
                conns = list(self.sensores.values())
            if not conns:
                return 'sin_sensor', None
            conn = random.choice(conns)
            slot = {'evt': threading.Event(), 'macs': None}
            conn.pendientes[ip] = slot
            try:
                conn.enviar({'tipo': 'PROBE_REQ', 'ip': ip, 'espera_s': espera})
                slot['evt'].wait(espera + 2)
            except OSError:
                return 'sin_sensor', None
            finally:
                conn.pendientes.pop(ip, None)
            return ('ok', set(slot['macs'])) if slot['macs'] is not None else ('sin_sensor', None)
        finally:
            with self.l_est:
                self.verificando.discard(ip)

    # ---------- detección (F5 y F6) ----------
    def _solicitada(self, ip, ahora):
        with self.l_est:
            return ahora - self.ultimo_req.get(ip, 0) <= SOLICITUD_VIGENTE_S

    def _exceso(self, ip, ahora, cfg):
        with self.l_est:
            q = self.no_solicitadas.setdefault(ip, deque())
            q.append(ahora)
            while q and ahora - q[0] > cfg['ventana_s']:
                q.popleft()
            return len(q) > cfg['umbral']

    def procesar_evento(self, ev):
        ip, mac, op = ev['ip'], ev['mac'].lower(), ev['op']
        if ip == '0.0.0.0':
            return
        ahora = time.time()
        cfg = self.bd.get_config()
        if op == 'request' and ev.get('destino'):
            with self.l_est:
                self.ultimo_req[ev['destino']] = ahora

        # lista blanca: par autorizado -> se acepta; misma IP con otra MAC -> alerta directa
        autorizada = self.bd.mac_lista_blanca(ip)
        if autorizada == mac:
            self.bd.guardar_asociacion(ip, mac)
            return
        if autorizada is not None:
            self.alerta('SUPLANTACION', ip, mac, 'alta', f'la IP está en lista blanca con MAC {autorizada}')
            return

        # respuestas no solicitadas por encima del umbral en la ventana de tiempo
        if op == 'reply' and not self._solicitada(ip, ahora) and self._exceso(ip, ahora, cfg):
            self.alerta('RESPUESTAS_NO_SOLICITADAS', ip, mac, 'media',
                        f'más de {cfg["umbral"]} respuestas en {cfg["ventana_s"]} s')

        conocida = self.bd.get_asociacion(ip)
        if conocida == mac:
            self.bd.guardar_asociacion(ip, mac)          # solo actualiza "visto"
            return

        estado, macs = self.verificar(ip, cfg['espera_sondeo'])
        if estado == 'ocupado':
            return
        if conocida is None:                              # IP nueva
            if estado == 'ok' and len(macs | {mac}) > 1:
                self.alerta('SUPLANTACION', ip, mac, 'alta', f'MAC en conflicto: {sorted(macs | {mac})}')
            else:
                self.bd.guardar_asociacion(ip, mac)
            return
        # misma IP, MAC distinta a la conocida
        if estado != 'ok':
            self.alerta('SUPLANTACION', ip, mac, 'media', f'cambio de MAC sin poder verificar (antes {conocida})')
        elif len(macs | {mac}) > 1:
            self.alerta('SUPLANTACION', ip, mac, 'alta', f'varias MAC responden por la IP: {sorted(macs | {mac})}')
        else:
            self.alerta('CAMBIO_ASOCIACION', ip, mac, 'baja', f'cambio verificado de {conocida} a {mac}')
            self.bd.guardar_asociacion(ip, mac)

    # ---------- alertas y notificación (F9) ----------
    def alerta(self, tipo, ip, mac, gravedad, detalle=''):
        clave, t = (tipo, ip, mac, detalle if ip is None else ''), time.time()
        with self.l_est:
            if t - self.recientes.get(clave, 0) < ANTIREPETICION_S:
                return
            self.recientes[clave] = t
        aid = self.bd.guardar_alerta(tipo, ip, mac, gravedad, detalle)
        print(f'[ALERTA {gravedad.upper()}] {tipo} ip={ip} mac={mac} {detalle}')
        ack = self.notificar({'id': aid, 'tipo': tipo, 'ip': ip, 'mac': mac, 'gravedad': gravedad, 'detalle': detalle})
        self.bd.marcar_notificada(aid, ack)

    def notificar(self, datos):
        """Avisa por los canales configurados: webhook HTTP y/o script (p. ej. notificar_telegram.sh).
        Devuelve None si no hay ningún canal, o True/False según si alguno lo recibió."""
        resultados = []
        url = self.bd.get_config()['webhook_url']
        if url:
            resultados.append(self._webhook(url, datos))
        script = os.environ.get('ARPVIGIA_NOTIFICADOR')
        if script:
            resultados.append(self._script(script, datos))
        return any(resultados) if resultados else None

    def _webhook(self, url, datos):
        try:
            req = urllib.request.Request(url, data=json.dumps(datos).encode(),
                                         headers={'Content-Type': 'application/json'}, method='POST')
            with urllib.request.urlopen(req, timeout=3) as resp:
                return 200 <= resp.status < 300
        except Exception as exc:
            print(f'[!] no se pudo notificar al webhook: {exc!r}')
            return False

    def _script(self, script, datos):
        """Ejecuta el script SIN shell: los datos viajan como argumentos, no como comandos."""
        args = [script, str(datos['tipo']), str(datos.get('ip') or '-'), str(datos.get('mac') or '-'),
                str(datos['gravedad']), str(datos.get('detalle') or '')]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=15)
            if r.returncode != 0:
                print(f'[!] el notificador falló: {r.stderr.strip()}')
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f'[!] no se pudo ejecutar el notificador: {exc!r}')
            return False
