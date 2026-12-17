# Etapa 5 — Sprint 5.2: herramientas locales de investigación

## Objetivo

Proveer consultas locales y estrictamente de solo lectura para que el agente
recupere eventos, correlaciones, ventanas de anomalía y metadatos de reglas Wazuh.

## Herramientas

- `lookup_events`: búsqueda por `event_id` exacto y filtros explícitos.
- `lookup_correlations`: búsqueda por `event_ids`, IP o tipo de correlación.
- `lookup_anomalies`: búsqueda por `event_ids`, IP y/o rango temporal.
- `lookup_wazuh_rules`: consulta de metadatos de reglas presentes en la exportación local.

Todas aceptan DataFrames o secuencias de diccionarios. No acceden a red, archivos,
shell, API Wazuh ni herramientas de respuesta. Las consultas requieren selectores
explícitos y limitan resultados a 500 registros como máximo.

## Trazabilidad

Se añade `event_ids` a las salidas de correlación:
- autenticación: IDs de fallos previos y del acceso exitoso;
- multi-host: IDs de los eventos que forman la ventana evaluada.

El cambio es aditivo y mantiene compatibilidad con DataFrames que no tengan
`event_id`; en ese caso la correlación devuelve una lista vacía de IDs, por lo
que no podrá usarse como evidencia trazable por `event_id`.

Las ventanas de anomalía ya incluyen `event_ids` desde la Etapa 4.

## Tratamiento de datos no confiables

Las descripciones Wazuh, logs y campos textuales se devuelven como datos. No se
interpretan como instrucciones ni se envían a un LLM. La salida no autoriza
acciones ni cambia el estado de una alerta.

## Contrato de salida

Cada herramienta devuelve:
- `tool`: nombre estable de la herramienta;
- `count`: número de registros devueltos;
- `truncated`: indica si se alcanzó el límite;
- `records`: registros serializables;
- `missing_event_ids` o `missing_rule_ids` cuando se solicitaron IDs exactos.

## Pruebas

Ejecutar desde la raíz del repositorio:

```bash
python -m pytest -q tests/test_agent_tools.py tests/test_correlation_event_ids.py
python -m pytest -q
```

## Límites y aceptación

- No es integración con Wazuh en vivo.
- No hay respuesta activa, cambios de configuración ni escritura en fuentes.
- No se demuestra rendimiento de producción ni se conecta todavía el orquestador.
- Para aceptar el sprint: tests focalizados y suite completa en verde; revisión del
  diff limitado a los archivos listados; trazabilidad de correlaciones probada.
