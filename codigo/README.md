# ARPVigía

Sistema distribuido de detección de ARP spoofing: **sensores** (captura ARP) → **servidor central** (TCP, un hilo por sensor, motor de detección, SQLite) → **API REST**.
Solo usa la biblioteca estándar de Python 3.9 o superior (sin `pip install`).

## Archivos y funciones del reporte
| Archivo | Contenido | Función |
|---|---|---|
| `sensor.py` | `parsear`, `capturar` | F1 captura de tramas ARP (socket crudo) |
| `sensor.py` | `mantener_conexion`, `_enviar` | F2 envío por TCP con reconexión y búfer |
| `sensor.py` | `sondear` | F3 sondeo ARP de verificación |
| `servidor.py` | `Manejador`, `ServidorTCP` | F4 servidor TCP concurrente |
| `nucleo.py` | `procesar_evento`, `verificar` | F5 tabla IP–MAC y detección por cambio |
| `nucleo.py` | `_exceso` | F6 respuestas no solicitadas por ventana de tiempo |
| `api.py` | `do_GET` | F7 API REST de consulta |
| `api.py` | `do_PUT`, `do_POST`, `do_DELETE` | F8 configuración y lista blanca con validación |
| `nucleo.py` | `alerta`, `notificar` | F9 registro de alertas y webhook |
| `bd.py`, `comun.py` | SQLite (D1, D2, D3), validación y mensajes | apoyo común |
| `simulador_sensor.py` | sensores falsos por TCP | pruebas CP-09 y CP-10 |

## Ejecución
1. Servidor (en la VM de ARPVigía):
   `python3 servidor.py --api-host 0.0.0.0`
   (por defecto la API solo escucha en 127.0.0.1; la API no tiene autenticación, úsala solo en el laboratorio).
2. Sensor (Linux, root, en cada segmento a vigilar):
   `sudo python3 sensor.py --iface enp0s3 --id S1 --servidor IP_DEL_SERVIDOR:5050`
3. Consultas:
   - `curl http://IP:8080/api/v1/estado`
   - `curl "http://IP:8080/api/v1/alertas?tipo=SUPLANTACION&limite=10"`
   - `curl -X PUT http://IP:8080/api/v1/configuracion -H "Content-Type: application/json" -d '{"umbral":20,"ventana_s":10,"webhook_url":"http://IP:9000/"}'`
   - `curl -X POST http://IP:8080/api/v1/lista-blanca -H "Content-Type: application/json" -d '{"ip":"192.168.10.1","mac":"aa:bb:cc:00:00:01"}'`

## Avisos a Telegram (bash)
1. En Telegram habla con **@BotFather**, escribe `/newbot` y guarda el *token*. Escríbele un mensaje a tu bot.
2. Tu `chat_id`: abre `https://api.telegram.org/bot<TOKEN>/getUpdates` en el navegador y busca `"chat":{"id":...}`.
3. Crea `~/.arpvigia_telegram` con permisos 600:
   ```
   TELEGRAM_TOKEN="123456:ABC..."
   TELEGRAM_CHAT_ID="123456789"
   ```
4. Prueba: `./notificar_telegram.sh --prueba` (te debe llegar un mensaje).
5. Arranca el servidor indicando el script:
   `ARPVIGIA_NOTIFICADOR="$PWD/notificar_telegram.sh" python3 servidor.py --avisar-sensor-caido`
Llega un mensaje por cada alerta (SUPLANTACION, RESPUESTAS_NO_SOLICITADAS, CAMBIO_ASOCIACION) y, con `--avisar-sensor-caido`, cuando un sensor se desconecta. El equipo del servidor necesita internet. El token es una contraseña: no lo subas a Git; si se filtra, revócalo con @BotFather.

## Pruebas sin red real (simulador)
- Normal: `python3 simulador_sensor.py --sensores 3 --escenario normal` (no debe generar alertas).
- Suplantación: `--escenario suplantacion` (alerta SUPLANTACION alta).
- Exceso de respuestas: `--escenario exceso --sensores 1`.
- Concurrencia (CP-09): `--sensores 3` o más, y revisar `/estado` mientras corre.
- Tolerancia a fallos (CP-10): con el simulador corriendo, detén y reinicia `servidor.py`; los sensores se reconectan solos.

## Cambios respecto al pseudocódigo del reporte (actualícenlo)
- Si una IP está en la lista blanca y llega con otra MAC, se alerta directamente (SUPLANTACION, gravedad alta).
- Un cambio de MAC que la verificación confirma con una sola MAC respondiendo genera una alerta baja `CAMBIO_ASOCIACION` y se actualiza D1.
- Un cambio de MAC que no se pudo verificar (sin sensores) genera SUPLANTACION de gravedad media.
- La misma alerta no se repite durante 30 s.
- Las alertas incluyen un campo `detalle`, y la API tiene además `GET /configuracion` y `GET /lista-blanca`.

## Límites y advertencias
- Solo detecta, no bloquea; solo IPv4.
- `sensor.py` no se pudo probar en este entorno (necesita Linux con interfaz real y root); pruébenlo en sus VM y ajusten lo que haga falta.
- Pruebas de ataque solo en laboratorio aislado con equipos propios.
- Este código fue generado con ayuda de IA (Claude). La rúbrica pide citar el código de terceros o de IA: declárenlo en el reporte (sección 2.6). Cada integrante debe entender, modificar y hacer commit de sus 3 funciones.
