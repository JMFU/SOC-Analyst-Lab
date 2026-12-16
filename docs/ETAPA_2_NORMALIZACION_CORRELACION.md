# Etapa 2 — Normalización y correlación

## Normalización
`src/ingestion/normalize.py` mapea alias habituales a un esquema común: timestamp UTC, IP origen/destino, usuario, tipo de evento, resultado, severidad, host, ID y fuente. Conserva el registro original en `raw_record` y documenta problemas en `normalization_warnings`.

## Correlaciones
- `failures_then_success`: fallos de autenticación seguidos de un acceso exitoso para la misma IP y cuenta dentro de una ventana configurable.
- `single_source_multi_host`: una IP contacta varios destinos dentro de una ventana configurable.

Son señales de actividad potencial, no incidentes confirmados. La correlación multi-host no demuestra movimiento lateral. Toda alerta requiere revisión humana; no hay bloqueo ni respuesta automática.

## Uso
```python
from src.ingestion.normalize import normalize_events, validate_normalized
from src.correlation.correlate import correlate_auth_sequences, correlate_multi_host
normalized = normalize_events(raw_df, source_name="sample_auth")
print(validate_normalized(normalized))
sequence_alerts = correlate_auth_sequences(normalized, window_minutes=15, failure_threshold=5)
host_alerts = correlate_multi_host(normalized, window_minutes=10, host_threshold=3)
```

Los alias deben adaptarse al proveedor real. `raw_record` puede contener datos personales: no subir logs sensibles a Git. Los eventos sin timestamp válido se marcan y quedan fuera de correlación.
