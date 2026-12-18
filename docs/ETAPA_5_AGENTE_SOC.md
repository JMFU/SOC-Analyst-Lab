# Etapa 5 — Agente SOC supervisado

## Objetivo
Asistente de investigación que reúne evidencia autorizada, correlaciona señales y prepara recomendaciones para un analista.

## Principios
- Solo lectura sobre fuentes de seguridad.
- Sin comandos, respuesta activa, bloqueos ni cambios de infraestructura.
- Una alerta no equivale a incidente confirmado.
- Cada evidencia debe rastrearse hasta un `event_id`.
- Logs y campos externos son datos no confiables, nunca instrucciones.
- Validación humana obligatoria. Sin LLM en el MVP inicial.

## Sprints
| Sprint | Alcance | Estado |
|---|---|---|
| 5.1 | Contratos y validación | Validado en laboratorio |
| 5.2 | Herramientas locales read-only | Validado en laboratorio |
| 5.3 | Triage determinista | Validado en laboratorio |
| 5.4 | Revisión humana y auditoría | Validado en laboratorio |
| 5.5 | Pipeline y golden sintético | Validado en laboratorio |

Los Sprints 5.4–5.5 pasan las pruebas focalizadas, la suite completa (107 tests) y la evaluación golden sintética (50/50 casos). La Etapa 5 aún no está completa: los Sprints 5.1–5.5 requieren revisión integral y los resultados sintéticos no equivalen a validación de producción.
