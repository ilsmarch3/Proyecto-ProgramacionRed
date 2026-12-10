#!/usr/bin/env python3
"""Sensor de ARPVigía (proceso 1.0). Solo Linux y con permisos de root (socket AF_PACKET).

Captura tramas ARP, las envía al servidor por TCP y atiende órdenes de sondeo.
Si se cae la conexión, sigue capturando, guarda los eventos en un búfer y reconecta solo.
"""
import argparse
import collections
import fcntl
import socket
import struct
import threading
import time

from comun import ahora, codificar, decodificar, ip_valida

ETH_ARP = 0x0806
BROADCAST = b'\xff' * 6
FMT_ARP = '!HHBBH6s4s6s4s'


def mac_str(b):
    return ':'.join('%02x' % x for x in b)


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(':'))


def datos_interfaz(iface):
    """MAC e IPv4 de la interfaz desde la que se escucha (necesarias para armar sondeos)."""
    with open(f'/sys/class/net/{iface}/address') as f:
        mac = f.read().strip()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack('256s', iface.encode()[:15]))[20:24])
    s.close()
    return mac, ip


def parsear(trama):
    """F1: interpreta una trama Ethernet con ARP. Devuelve None si no es ARP IPv4 válido."""
    if len(trama) < 42 or struct.unpack('!H', trama[12:14])[0] != ETH_ARP:
        return None
    htype, ptype, hlen, plen, op, sha, spa, tha, tpa = struct.unpack(FMT_ARP, trama[14:42])
    if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or op not in (1, 2):
        return None
    return {'op': 'request' if op == 1 else 'reply', 'mac': mac_str(sha), 'ip': socket.inet_ntoa(spa),
            'destino': socket.inet_ntoa(tpa)}


class Sensor:
    def __init__(self, sensor_id, iface, host, puerto):
        self.id, self.host, self.puerto = sensor_id, host, puerto
        self.mac, self.ip = datos_interfaz(iface)
        self.raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_ARP))
        self.raw.bind((iface, 0))
        self.raw.settimeout(1.0)
        self.tcp = None
        self.l_tcp = threading.Lock()
        self.buffer = collections.deque(maxlen=1000)     # eventos pendientes mientras no hay conexión
        self.sondeos = {}
        self.l_sond = threading.Lock()

    # ---------- F2: transporte TCP con reconexión ----------
    def _enviar(self, msg):
        with self.l_tcp:
            if self.tcp is None:
                if msg['tipo'] == 'ARP_EVT':
                    self.buffer.append(msg)
                return
            try:
                self.tcp.sendall(codificar(msg))
            except OSError:
                self._cerrar_tcp()
                if msg['tipo'] == 'ARP_EVT':
                    self.buffer.append(msg)

    def _cerrar_tcp(self):
        if self.tcp is not None:
            try:
                self.tcp.close()
            except OSError:
                pass
            self.tcp = None

    def mantener_conexion(self):
        espera = 1
        while True:
            with self.l_tcp:
                conectado = self.tcp is not None
            if conectado:
                time.sleep(1)
                continue
            try:
                s = socket.create_connection((self.host, self.puerto), timeout=5)
                s.settimeout(None)
                s.sendall(codificar({'tipo': 'HELLO', 'sensor': self.id}))
                with self.l_tcp:
                    self.tcp = s
                    while self.buffer:                   # vaciar lo acumulado durante la caída
                        s.sendall(codificar(self.buffer.popleft()))
                threading.Thread(target=self._leer_servidor, args=(s,), daemon=True).start()
                print(f'[sensor {self.id}] conectado a {self.host}:{self.puerto}')
                espera = 1
            except OSError as exc:
                print(f'[sensor {self.id}] sin conexión ({exc}); reintento en {espera} s')
                time.sleep(espera)
                espera = min(espera * 2, 10)

    def _leer_servidor(self, s):
        try:
            for linea in s.makefile('rb'):
                try:
                    msg = decodificar(linea)
                except ValueError:
                    continue
                if msg.get('tipo') == 'PROBE_REQ' and ip_valida(msg.get('ip')):
                    threading.Thread(target=self.sondear, args=(msg['ip'], float(msg.get('espera_s', 2))),
                                     daemon=True).start()
        except OSError:
            pass
        with self.l_tcp:
            if self.tcp is s:
                self._cerrar_tcp()

    # ---------- F3: sondeo ARP de verificación ----------
    def sondear(self, ip, espera):
        with self.l_sond:
            self.sondeos[ip] = set()
        eth = BROADCAST + mac_bytes(self.mac) + struct.pack('!H', ETH_ARP)
        arp = struct.pack(FMT_ARP, 1, 0x0800, 6, 4, 1, mac_bytes(self.mac), socket.inet_aton(self.ip),
                          b'\x00' * 6, socket.inet_aton(ip))
        try:
            self.raw.send(eth + arp)
        except OSError as exc:
            print(f'[sensor {self.id}] no se pudo enviar el sondeo: {exc}')
        time.sleep(espera)
        with self.l_sond:
            macs = self.sondeos.pop(ip, set())
        self._enviar({'tipo': 'PROBE_RES', 'ip': ip, 'macs': sorted(macs)})

    # ---------- F1: captura ----------
    def capturar(self):
        print(f'[sensor {self.id}] escuchando ARP en {self.mac}/{self.ip}')
        while True:
            try:
                trama = self.raw.recv(2048)
            except socket.timeout:
                continue
            ev = parsear(trama)
            if ev is None:
                continue
            if ev['op'] == 'reply':
                with self.l_sond:
                    if ev['ip'] in self.sondeos:
                        self.sondeos[ev['ip']].add(ev['mac'])
            ev.update({'tipo': 'ARP_EVT', 'sensor': self.id, 'hora': ahora()})
            self._enviar(ev)


def main():
    ap = argparse.ArgumentParser(description='Sensor ARPVigía (requiere root)')
    ap.add_argument('--servidor', default='127.0.0.1:5050')
    ap.add_argument('--iface', required=True, help='interfaz a escuchar, p. ej. eth0 o enp0s3')
    ap.add_argument('--id', default='S1')
    a = ap.parse_args()
    host, puerto = a.servidor.rsplit(':', 1)
    sensor = Sensor(a.id, a.iface, host, int(puerto))
    threading.Thread(target=sensor.mantener_conexion, daemon=True).start()
    try:
        sensor.capturar()
    except KeyboardInterrupt:
        print('\nSensor detenido')


if __name__ == '__main__':
    main()
