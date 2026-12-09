# ARPVigía

Sistema distribuido de detección de **ARP spoofing** en una LAN institucional.
Proyecto Integrador de Programación en Red (NRC 19141).

**Equipo:** [nombre del equipo] · **Integrantes:** [Integrante 1], [Integrante 2], [Integrante 3]

## ¿Qué hace?
Sensores capturan tramas ARP y las envían por TCP a un servidor central concurrente. El servidor mantiene la tabla IP–MAC, verifica con sondeos ARP las asociaciones dudosas, detecta suplantación y exceso de respuestas no solicitadas, guarda las alertas, avisa por Telegram (script en bash) y expone el estado por una API REST.

```
LAN ──> Sensores (sockets crudos) ──TCP :5050──> Servidor central (hilos + motor de detección + SQLite) ──> API REST :8080
                                                                      └──> notificar_telegram.sh ──> Telegram
```

## Estructura
| Carpeta | Contenido |
|---|---|
| `codigo/` | Sensor, servidor, motor de detección, API REST, simulador y notificador en bash. Instrucciones en `codigo/README.md` |
| `docs/reporte/` | Reporte del proyecto (Word), con la estructura de la rúbrica |
| `docs/entregas/` | PDF de la búsqueda exploratoria (Parte A) y la propuesta con DFD (Parte B), primera versión |
| `docs/diagramas/` | DFD de contexto, DFD de nivel 1 y arquitectura (PNG) |

## Inicio rápido
```bash
cd codigo
python3 servidor.py                                   # servidor (API en 127.0.0.1:8080)
python3 simulador_sensor.py --escenario suplantacion  # sensores simulados, sin tráfico real
curl http://127.0.0.1:8080/api/v1/alertas
```
Con red real (Linux y root): `sudo python3 sensor.py --iface enp0s3 --id S1 --servidor IP:5050`.
Avisos a Telegram: ver la sección correspondiente en `codigo/README.md`.

## Autoría por integrante
| Integrante | Funciones | Archivos |
|---|---|---|
| [Integrante 1] | F1 captura ARP, F2 transporte TCP con reconexión, F3 sondeo de verificación | `codigo/sensor.py` |
| [Integrante 2] | F4 servidor TCP concurrente, F5 tabla IP–MAC y detección por cambio, F6 exceso de respuestas | `codigo/servidor.py`, `codigo/nucleo.py` |
| [Integrante 3] | F7 API de consulta, F8 configuración y lista blanca, F9 alertas y notificación | `codigo/api.py`, `codigo/nucleo.py`, `codigo/notificar_telegram.sh` |

La autoría se respalda con el historial de commits de cada integrante.

## Uso de IA y código de terceros
El código base y los borradores de los documentos se elaboraron con ayuda de Claude (Anthropic). El diseño, la integración, las pruebas y el reporte final son responsabilidad del equipo. [Completar con tutoriales o repositorios de terceros, si se usaron.]

## Advertencia
Herramienta de **detección**. Las pruebas de ataque deben hacerse solo en un laboratorio aislado, con equipos propios. La API no tiene autenticación: no la expongas fuera del laboratorio.
