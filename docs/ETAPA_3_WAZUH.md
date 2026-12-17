# Etapa 3 — Integración Wazuh (solo lectura)

## Alcance implementado en este paquete

- Lectura local de `alerts.json` en formato NDJSON (un objeto JSON por línea) o JSON como objeto/lista.
- Adaptación de alertas Wazuh 4.x al esquema canónico de `src.ingestion.normalize` de la Etapa 2.
- Conservación del contexto Wazuh (`rule`, `agent`, `location`, `full_log`, MITRE y objeto original) en columnas `wazuh_*` y `raw_record`.
- Diagnóstico de calidad y pruebas de errores de parsing.
- No hay conexión remota, escritura en Wazuh, cambios de configuración ni respuesta activa.

## Mapeo

| Esquema SOC | Campo Wazuh | Regla |
|---|---|---|
| `timestamp` | `timestamp` / `@timestamp` | Se normaliza a UTC por Etapa 2 |
| `source_ip` | `data.srcip`, `data.src_ip`, `data.source_ip` | No se sustituye por `agent.ip` |
| `destination_ip` | `data.dstip`, `data.dest_ip` | Puede quedar vacío |
| `username` | `data.srcuser`, `data.src_user`, `data.user`, `data.username`, `data.dstuser` | Puede quedar vacío |
| `event_type` | `rule.description` | `wazuh_alert` si falta |
| `outcome` | `data.outcome`, `data.status`, `data.result`, `data.action` | `unknown` si no existe; no se infiere |
| `severity` | `rule.level` | Nivel Wazuh, no severidad universal |
| `host` | `agent.name` | Host/agente que reporta |
| `event_id` | `id` | No se fabrica un ID si falta |
| `source` | constante `wazuh` | Identifica el origen |

## Uso

```python
from src.ingestion.wazuh import read_wazuh_alerts, validate_wazuh_events
from src.correlation.correlate import correlate_auth_sequences

events = read_wazuh_alerts("data/samples/wazuh_alerts_sample.ndjson")
print(validate_wazuh_events(events))
print(events[["timestamp", "source_ip", "username", "event_type", "severity", "host"]])
# Solo si los campos de outcome existen y están correctamente decodificados:
print(correlate_auth_sequences(events, window_minutes=15, failure_threshold=5))
```

## Límites y decisiones

- `alerts.json` contiene alertas que superaron reglas y umbrales configurados; no representa todos los eventos recopilados. `archives.json` puede incluir eventos sin alerta y está deshabilitado por defecto. Esta etapa no activa el archivado.
- Los campos bajo `data` dependen del decoder/integración y del origen del log. Validar el mapeo con una muestra real sanitizada de la instalación objetivo.
- `agent.ip` identifica al agente, no necesariamente al origen de la conexión. Se conserva como `wazuh_agent_ip`.
- `rule.level` se conserva como `severity`, pero debe interpretarse según la clasificación Wazuh.
- `outcome` no se deduce del texto de la regla ni del nivel.
- El parser falla ante una línea malformada en lugar de descartarla silenciosamente.
- No enviar credenciales, JWT, IPs internas sensibles, usuarios reales ni `full_log` privados a GitHub/Colab.

## Criterios de aceptación

- [ ] `pytest -q` pasa con el repositorio completo.
- [ ] El notebook procesa el fixture sintético.
- [ ] `validate_wazuh_events` confirma esquema válido y diagnósticos.
- [ ] Se inspecciona una exportación Wazuh real, sanitizada y autorizada, y se ajustan alias si aplica.
- [ ] Se registra commit, versión de Python, dependencias y salida de pruebas.

La etapa permanece **en validación** hasta ejecutar los checks anteriores en el repositorio integrado y contrastar el mapeo con datos de la versión Wazuh objetivo.

## Referencias oficiales consultadas

- Alertas del manager: https://documentation.wazuh.com/current/user-manual/manager/alert-management.html
- Archivos de eventos y archivado: https://documentation.wazuh.com/current/user-manual/manager/event-logging.html
- API del manager y autenticación: https://documentation.wazuh.com/current/user-manual/api/reference.html
- Esquema común Wazuh: https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/key-wcs-fields.html

La documentación `current` puede cambiar entre versiones. Antes de conectar una instancia concreta, confirmar versión del manager y estructura de los eventos exportados.
