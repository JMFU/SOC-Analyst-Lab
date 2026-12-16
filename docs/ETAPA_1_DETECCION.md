# Etapa 1 — Detección avanzada de autenticación

## Detecciones
- **Password Guessing — T1110.001:** varios fallos contra una cuenta desde una IP.
- **Password Spraying — T1110.003:** fallos distribuidos entre varias cuentas desde una IP.
- **Fuerza bruta genérica — T1110:** volumen de fallos desde una IP, sin clasificar el patrón.

## Esquema requerido
DataFrame con `timestamp`, `source_ip`, `username`, `outcome`. Valores de fallo reconocidos: `fail`, `failed`, `failure`, `denied`, `invalid`, `error`. Las fechas se interpretan como UTC.

## Ejemplo
```python
import pandas as pd
from src.detection.brute_force import DetectionConfig, detect_auth_attacks

events = pd.read_csv("auth_events.csv")
config = DetectionConfig(window_minutes=10, guessing_threshold=5,
                         spraying_threshold=10, brute_force_threshold=8)
alerts = detect_auth_attacks(events, config)
display(alerts)
```

## Limitaciones y seguridad
Los logs no revelan por sí solos qué contraseña se probó; por tanto, T1110.003 describe un patrón compatible con spraying, no demuestra reutilización de contraseña. Una alerta es actividad potencial, no un incidente confirmado. Toda alerta requiere validación humana. No se implementan bloqueos ni respuestas automáticas. `evaluate_alerts` calcula una precisión aproximada por IP cuando se dispone de una columna de verdad-terreno; no sustituye la evaluación de analistas.

## Pruebas
Desde la raíz del repositorio: `python -m pytest -q`.
