"""API REST (proceso 5.0 y 6.0 del DFD). Prefijo /api/v1."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from comun import ip_valida, mac_valida

PREFIJO = '/api/v1'
MAX_CUERPO = 10_000


def crear_api(motor, host, puerto):
    bd = motor.bd

    class Manejador(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            print(f'[api] {self.address_string()} {fmt % args}')

        def _resp(self, codigo, datos=None):
            cuerpo = b'' if datos is None else json.dumps(datos, ensure_ascii=False).encode()
            self.send_response(codigo)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(cuerpo)))
            self.end_headers()
            if cuerpo:
                self.wfile.write(cuerpo)

        def _cuerpo_json(self):
            try:
                n = int(self.headers.get('Content-Length', 0))
            except ValueError:
                n = -1
            if n <= 0 or n > MAX_CUERPO:
                self._resp(400, {'error': 'cuerpo ausente o demasiado grande'})
                return None
            try:
                datos = json.loads(self.rfile.read(n))
            except ValueError:
                self._resp(400, {'error': 'JSON inválido'})
                return None
            if not isinstance(datos, dict):
                self._resp(400, {'error': 'se esperaba un objeto JSON'})
                return None
            return datos

        def _ruta(self):
            u = urlparse(self.path)
            if not u.path.startswith(PREFIJO):
                return None, None
            return u.path[len(PREFIJO):].rstrip('/') or '/', parse_qs(u.query)

        def do_GET(self):
            ruta, q = self._ruta()
            if ruta == '/estado':
                self._resp(200, {'estado': 'activo', 'sensores': motor.num_sensores(),
                                 'asociaciones': len(bd.asociaciones()), 'alertas_24h': bd.contar_alertas_24h()})
            elif ruta == '/asociaciones':
                self._resp(200, bd.asociaciones())
            elif ruta == '/alertas':
                try:
                    limite = min(max(int(q.get('limite', ['50'])[0]), 1), 500)
                except ValueError:
                    return self._resp(400, {'error': 'limite debe ser entero'})
                self._resp(200, bd.alertas(q.get('tipo', [None])[0], limite))
            elif ruta == '/configuracion':
                self._resp(200, bd.get_config())
            elif ruta == '/lista-blanca':
                self._resp(200, bd.lista_blanca())
            else:
                self._resp(404, {'error': 'ruta no encontrada'})

        def do_PUT(self):
            ruta, _ = self._ruta()
            if ruta != '/configuracion':
                return self._resp(404, {'error': 'ruta no encontrada'})
            datos = self._cuerpo_json()
            if datos is None:
                return
            reglas = {'umbral': lambda v: isinstance(v, int) and 1 <= v <= 10_000,
                      'ventana_s': lambda v: isinstance(v, int) and 1 <= v <= 3600,
                      'espera_sondeo': lambda v: isinstance(v, (int, float)) and 0.5 <= v <= 10,
                      'webhook_url': lambda v: isinstance(v, str) and (v == '' or v.startswith(('http://', 'https://')))}
            for k, v in datos.items():
                if k not in reglas or not reglas[k](v):
                    return self._resp(400, {'error': f'parámetro inválido: {k}'})
            bd.set_config(datos)
            self._resp(200, {'ok': True})

        def do_POST(self):
            ruta, _ = self._ruta()
            if ruta != '/lista-blanca':
                return self._resp(404, {'error': 'ruta no encontrada'})
            datos = self._cuerpo_json()
            if datos is None:
                return
            if not ip_valida(datos.get('ip')):
                return self._resp(400, {'error': 'ip inválida'})
            if not mac_valida(datos.get('mac')):
                return self._resp(400, {'error': 'mac inválida'})
            bd.agregar_lista_blanca(datos['ip'], datos['mac'])
            self._resp(201, {'ip': datos['ip'], 'mac': datos['mac'].lower()})

        def do_DELETE(self):
            ruta, _ = self._ruta()
            if ruta and ruta.startswith('/lista-blanca/'):
                ip = ruta.split('/')[-1]
                if not ip_valida(ip):
                    return self._resp(400, {'error': 'ip inválida'})
                return self._resp(204) if bd.quitar_lista_blanca(ip) else self._resp(404, {'error': 'no existe'})
            self._resp(404, {'error': 'ruta no encontrada'})

    return ThreadingHTTPServer((host, puerto), Manejador)
