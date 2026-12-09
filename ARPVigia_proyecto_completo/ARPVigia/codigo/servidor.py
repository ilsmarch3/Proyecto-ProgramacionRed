#!/usr/bin/env python3
"""Servidor central de ARPVigía: recibe eventos de sensores por TCP (un hilo por conexión) y expone la API REST."""
import argparse
import socketserver
import threading

from api import crear_api
from bd import BD
from comun import codificar, decodificar, ip_valida, mac_valida
from nucleo import ConexionSensor, Motor

MAX_LINEA = 8192


class ServidorTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Manejador(socketserver.StreamRequestHandler):
    def _error(self, codigo, detalle, conn=None):
        msg = {'tipo': 'ERROR', 'codigo': codigo, 'detalle': detalle}
        try:
            conn.enviar(msg) if conn else self.request.sendall(codificar(msg))
        except OSError:
            pass

    def handle(self):
        motor, conn = self.server.motor, None
        try:
            for linea in self.rfile:
                if len(linea) > MAX_LINEA:
                    self._error(400, 'mensaje demasiado largo', conn)
                    continue
                try:
                    msg = decodificar(linea)
                except ValueError:                      # incluye JSON inválido y UnicodeDecodeError
                    self._error(400, 'JSON inválido', conn)
                    continue
                tipo = msg.get('tipo')
                if tipo == 'HELLO':
                    conn = ConexionSensor(str(msg.get('sensor', self.client_address[0])), self.request)
                    motor.registrar_sensor(conn)
                    conn.enviar({'tipo': 'ACK'})
                elif conn is None:
                    self._error(400, 'primero debe enviarse HELLO')
                elif tipo == 'ARP_EVT':
                    if (msg.get('op') in ('request', 'reply') and ip_valida(msg.get('ip'))
                            and mac_valida(msg.get('mac'))):
                        motor.encolar(msg)
                        conn.enviar({'tipo': 'ACK'})
                    else:
                        self._error(400, 'campos de ARP_EVT inválidos', conn)
                elif tipo == 'PROBE_RES':
                    motor.resolver_sondeo(conn, msg)
                else:
                    self._error(400, f'tipo desconocido: {tipo}', conn)
        except OSError:
            pass                                          # el sensor se cayó: se limpia abajo
        finally:
            if conn:
                motor.quitar_sensor(conn)


def main():
    ap = argparse.ArgumentParser(description='Servidor central ARPVigía')
    ap.add_argument('--host', default='0.0.0.0')
    ap.add_argument('--puerto', type=int, default=5050)
    ap.add_argument('--api-host', default='127.0.0.1', help='usar 0.0.0.0 para consultar desde otra máquina')
    ap.add_argument('--api-puerto', type=int, default=8080)
    ap.add_argument('--bd', default='arpvigia.db')
    ap.add_argument('--avisar-sensor-caido', action='store_true', help='enviar aviso cuando un sensor se desconecte')
    a = ap.parse_args()

    motor = Motor(BD(a.bd))
    motor.avisar_sensor_caido = a.avisar_sensor_caido
    api = crear_api(motor, a.api_host, a.api_puerto)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    srv = ServidorTCP((a.host, a.puerto), Manejador)
    srv.motor = motor
    print(f'ARPVigía: sensores en {a.host}:{a.puerto} | API en http://{a.api_host}:{a.api_puerto}/api/v1')
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\nCerrando...')


if __name__ == '__main__':
    main()
