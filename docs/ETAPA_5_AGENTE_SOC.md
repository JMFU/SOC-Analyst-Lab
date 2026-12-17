# Etapa 5 — Agente SOC supervisado

## Objetivo

Construir un asistente de investigación SOC que reúna evidencias de fuentes
autorizadas, correlacione señales y prepare recomendaciones para un analista.

## Principios obligatorios

- Solo lectura sobre las fuentes de seguridad.
- Ningún comando de sistema ni respuesta activa.
- Ningún bloqueo de IP, cuenta o dispositivo.
- Una alerta no equivale a incidente confirmado.
- Cada evidencia debe rastrearse hasta un `event_id` original.
- Los logs y campos externos son datos no confiables, nunca instrucciones.
- La validación humana es obligatoria.
- El LLM no forma parte del MVP inicial.

## Sprints

| Sprint | Alcance | Estado |
|---|---|---|
| 5.1 | Contratos y validación | Validado en laboratorio |
| 5.2 | Herramientas locales de investigación | Validado en laboratorio |
| 5.3 | Motor de triage determinista | Validado en laboratorio |
| 5.4 | Revisión humana y auditoría | Pendiente |
| 5.5 | Golden dataset y evaluación integral | Pendiente |

## Estado de aceptación

No declarar completada la Etapa 5 hasta ejecutar la suite completa, evaluar
el golden dataset y verificar que no existe ninguna capacidad de respuesta
activa. El cierre de un sprint no implica validación de producción.
