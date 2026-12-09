"""Persistencia en SQLite: D1 asociaciones, D2 alertas, D3 configuración y lista blanca."""
import datetime
import sqlite3
import threading

from comun import ahora

ESQUEMA = """
CREATE TABLE IF NOT EXISTS asociaciones (ip TEXT PRIMARY KEY, mac TEXT NOT NULL, visto TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alertas (
    id INTEGER PRIMARY KEY AUTOINCREMENT, tipo TEXT NOT NULL, ip TEXT, mac TEXT,
    gravedad TEXT NOT NULL, detalle TEXT, hora TEXT NOT NULL, notificada INTEGER);
CREATE TABLE IF NOT EXISTS config (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS lista_blanca (ip TEXT PRIMARY KEY, mac TEXT NOT NULL);
"""
DEFAULTS = {'umbral': 20, 'ventana_s': 10, 'espera_sondeo': 2, 'webhook_url': ''}


class BD:
    def __init__(self, ruta='arpvigia.db'):
        self.con = sqlite3.connect(ruta, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.lock = threading.Lock()          # SQLite compartido entre hilos
        with self.lock:
            self.con.executescript(ESQUEMA)
            for k, v in DEFAULTS.items():
                self.con.execute('INSERT OR IGNORE INTO config VALUES (?,?)', (k, str(v)))
            self.con.commit()

    def _q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.con.execute(sql, args).fetchall()]

    def _x(self, sql, args=()):
        with self.lock:
            cur = self.con.execute(sql, args)
            self.con.commit()
            return cur

    # ---- configuración (D3) ----
    def get_config(self):
        c = {r['clave']: r['valor'] for r in self._q('SELECT * FROM config')}
        return {'umbral': int(c['umbral']), 'ventana_s': int(c['ventana_s']),
                'espera_sondeo': float(c['espera_sondeo']), 'webhook_url': c['webhook_url']}

    def set_config(self, cambios):
        for k, v in cambios.items():
            self._x('INSERT OR REPLACE INTO config VALUES (?,?)', (k, str(v)))

    # ---- lista blanca (D3) ----
    def lista_blanca(self):
        return self._q('SELECT ip, mac FROM lista_blanca ORDER BY ip')

    def mac_lista_blanca(self, ip):
        r = self._q('SELECT mac FROM lista_blanca WHERE ip=?', (ip,))
        return r[0]['mac'] if r else None

    def agregar_lista_blanca(self, ip, mac):
        self._x('INSERT OR REPLACE INTO lista_blanca VALUES (?,?)', (ip, mac.lower()))

    def quitar_lista_blanca(self, ip):
        return self._x('DELETE FROM lista_blanca WHERE ip=?', (ip,)).rowcount > 0

    # ---- asociaciones (D1) ----
    def get_asociacion(self, ip):
        r = self._q('SELECT mac FROM asociaciones WHERE ip=?', (ip,))
        return r[0]['mac'] if r else None

    def guardar_asociacion(self, ip, mac):
        self._x('INSERT OR REPLACE INTO asociaciones VALUES (?,?,?)', (ip, mac.lower(), ahora()))

    def asociaciones(self):
        return self._q('SELECT ip, mac, visto FROM asociaciones ORDER BY ip')

    # ---- alertas (D2) ----
    def guardar_alerta(self, tipo, ip, mac, gravedad, detalle):
        cur = self._x('INSERT INTO alertas (tipo, ip, mac, gravedad, detalle, hora) VALUES (?,?,?,?,?,?)',
                      (tipo, ip, mac, gravedad, detalle, ahora()))
        return cur.lastrowid

    def marcar_notificada(self, alerta_id, ok):
        self._x('UPDATE alertas SET notificada=? WHERE id=?', (None if ok is None else int(ok), alerta_id))

    def alertas(self, tipo=None, limite=50):
        if tipo:
            return self._q('SELECT * FROM alertas WHERE tipo=? ORDER BY id DESC LIMIT ?', (tipo, limite))
        return self._q('SELECT * FROM alertas ORDER BY id DESC LIMIT ?', (limite,))

    def contar_alertas_24h(self):
        desde = (datetime.datetime.now() - datetime.timedelta(hours=24)).isoformat(timespec='seconds')
        return self._q('SELECT COUNT(*) AS n FROM alertas WHERE hora >= ?', (desde,))[0]['n']
