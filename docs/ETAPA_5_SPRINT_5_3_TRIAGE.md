# Sprint 5.3 — Motor de triage determinista

## Objetivo

Convertir eventos, correlaciones y anomalías trazables en una hipótesis de
investigación y recomendaciones para el analista. El motor no confirma
incidentes y no ejecuta acciones.

## Reglas de decisión v1

| Señal estructurada | Prioridad | Confianza inicial |
|---|---|---|
| `failures_then_success` con `event_ids` del caso | high | medium |
| `single_source_multi_host` con `event_ids` del caso | medium | medium |
| `is_anomaly is True` con `event_ids` del caso | medium | low |
| Dos o más familias con conjuntos de `event_id` disjuntos | máximo de las reglas anteriores | high |
| Sin señal enlazada | undetermined | undetermined |

- `critical` no se asigna automáticamente en esta versión.
- Las señales se aceptan solo si comparten al menos un `event_id` con el caso.
- Evidencia y MITRE se derivan de eventos del caso, no de texto libre de correlaciones.
- Un tipo de correlación desconocido se ignora.
- La anomalía requiere el booleano estricto `True`; valores como `1` o `"true"` no bastan.
- La prioridad expresa urgencia de investigación, no certeza.
- La confianza expresa consistencia de señales estructuradas, no probabilidad estadística.
- La confianza `high` exige al menos dos familias con linajes de `event_id` disjuntos; señales que reutilizan los mismos eventos no se consideran corroboración independiente.
- Un caso sin señal enlazada se marca `insufficient_evidence`.
- Toda salida exige `human_validation.required=true` y `decision=pending`.

## Seguridad y límites

- Sin LLM, shell, red, API Wazuh, escritura ni respuesta activa.
- Logs, descripciones, razones y demás texto externo son datos no confiables.
- No se copian razones ni descripciones externas a hipótesis o recomendaciones.
- El motor no interpreta instrucciones incluidas en eventos.
- No se asigna prioridad `critical` automáticamente.
- Las recomendaciones son tareas de revisión humana, no comandos operativos.

## Integración

```python
from src.agent import triage_case

report = triage_case(
    case_payload,
    correlations=correlation_lookup_result,
    anomalies=anomaly_lookup_result,
)
```

`correlations` y `anomalies` pueden ser listas de registros o resultados de
lookup con la forma `{"records": [...]}`.

## Pruebas

```bash
python -m pytest -q tests/test_agent_triage.py
python -m pytest -q
```

El sprint solo se acepta tras ejecutar ambas órdenes en la rama de integración
y revisar el diff. Las pruebas de preparación no sustituyen esa validación.

## Validación de integración

- Rama: `etapa5/sprint-5.2-readonly-tools`
- Commit base: `d7beffd` (Sprint 5.2).
- `python -m pytest -q tests/test_agent_triage.py`: 21 passed.
- `python -m pytest -q`: 94 passed.
- El diff se limita al motor de triage, sus pruebas, las exportaciones del
  paquete y la documentación de Etapa 5.

## Limitaciones pendientes

- Las reglas son heurísticas; deben calibrarse con el golden dataset.
- La confianza es ordinal y explicativa, no una probabilidad.
- No existe persistencia de decisiones humanas (Sprint 5.4).
- No existe evaluación integral contra golden dataset (Sprint 5.5).
- No hay validación con datos operativos ni producción.
