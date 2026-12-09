#!/usr/bin/env python3
"""Simulador de sensores SIN sockets crudos ni tráfico real: solo envía mensajes JSON al servidor.
Sirve para probar el servidor y la API (concurrencia, tolerancia a fallos) en cualquier equipo.

Escenarios:  normal | suplantacion | exceso
"""
import argparse
import socket
import threading
import time

from comun import ahora, codificar, decodificar

GATEWAY = ('192.168.10.1', 'aa:bb:cc:00:00:01')
CLIENTE = ('192.168.10.20', 'aa:bb:cc:00:00:20')      # equipo que hace las solicitudes ARP
HOSTS = [GATEWAY, ('192.168.10.10', 'aa:bb:cc:00:00:10'), ('192.168.10.11', 'aa:bb:cc:00:00:11'), CLIENTE]
ATACANTE = 'aa:bb:cc:00:00:99'


def evento(sensor, op, ip, mac, destino='192.168.10.20'):
    return {'tipo': 'ARP_EVT', 'sensor': sensor, 'op': op, 'ip': ip, 'mac': mac, 'destino': destino, 'hora': ahora()}


def responder_sondeos(s, escenario, parar):
    """Atiende PROBE_REQ como lo haría el sensor real: devuelve las MAC que 'respondieron'."""
    try:
        for linea in s.makefile('rb'):
            if parar.is_set():
                return
            msg = decodificar(linea)
            if msg.get('tipo') == 'PROBE_REQ':
                ip = msg['ip']
                macs = [m for i, m in HOSTS if i == ip]
                if escenario == 'suplantacion' and ip == GATEWAY[0]:
                    macs.append(ATACANTE)
                time.sleep(0.3)
                s.sendall(codificar({'tipo': 'PROBE_RES', 'ip': ip, 'macs': macs}))
    except (OSError, ValueError):
        pass


def sensor(sid, host, puerto, escenario, duracion, resumen):
    fin, enviados, parar = time.time() + duracion, 0, threading.Event()
    while time.time() < fin:
        try:
            s = socket.create_connection((host, puerto), timeout=5)
        except OSError:
            time.sleep(1)                              # servidor caído: reintentar
            continue
        s.sendall(codificar({'tipo': 'HELLO', 'sensor': sid}))
        threading.Thread(target=responder_sondeos, args=(s, escenario, parar), daemon=True).start()
        try:
            t0, atacado = time.time(), False
            while time.time() < fin:
                for ip, mac in HOSTS:                      # tráfico normal: solicitud y luego respuesta
                    s.sendall(codificar(evento(sid, 'request', CLIENTE[0], CLIENTE[1], destino=ip)))
                    s.sendall(codificar(evento(sid, 'reply', ip, mac)))
                    enviados += 2
                if escenario == 'suplantacion' and not atacado and time.time() - t0 > 2:
                    s.sendall(codificar(evento(sid, 'reply', GATEWAY[0], ATACANTE)))
                    enviados += 1
                    atacado = True
                if escenario == 'exceso' and not atacado:
                    for _ in range(40):
                        s.sendall(codificar(evento(sid, 'reply', '192.168.10.50', 'aa:bb:cc:00:00:50')))
                        enviados += 1
                    atacado = True
                time.sleep(0.5)
        except OSError:
            print(f'[sim {sid}] conexión perdida, reconectando...')
            time.sleep(1)
        finally:
            parar.set()
            s.close()
            parar = threading.Event()
    resumen[sid] = enviados


def main():
    ap = argparse.ArgumentParser(description='Simulador de sensores ARPVigía')
    ap.add_argument('--servidor', default='127.0.0.1:5050')
    ap.add_argument('--sensores', type=int, default=3)
    ap.add_argument('--escenario', choices=['normal', 'suplantacion', 'exceso'], default='normal')
    ap.add_argument('--duracion', type=int, default=10)
    a = ap.parse_args()
    host, puerto = a.servidor.rsplit(':', 1)
    resumen, hilos = {}, []
    for i in range(1, a.sensores + 1):
        h = threading.Thread(target=sensor, args=(f'S{i}', host, int(puerto), a.escenario, a.duracion, resumen))
        h.start()
        hilos.append(h)
    for h in hilos:
        h.join()
    print('eventos enviados por sensor:', resumen)


if __name__ == '__main__':
    main()
