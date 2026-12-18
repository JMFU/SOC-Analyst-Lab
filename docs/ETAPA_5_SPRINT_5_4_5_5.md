# Sprint conjunto 5.4–5.5 — Revisión humana, auditoría y evaluación integral

## Sprint 5.4 — revisión y auditoría
- `create_review_event` genera un evento separado; nunca muta el reporte original.
- Cada decisión exige revisor, justificación y timestamp UTC.
- Transiciones: `pending` -> `accepted`, `rejected`, `escalated`, `needs_more_evidence`; desde `needs_more_evidence` se permite una decisión final.
- `audit.py` conserva eventos JSONL con secuencia y cadena SHA-256.
- Detecta alteraciones de registros y borrados/reordenamientos intermedios. No detecta por sí sola la eliminación del sufijo final del archivo: se necesita un checkpoint externo para detectar truncamiento de cola.
- La cadena es tamper-evident, no inmutable ante un atacante con control de escritura. No hay firma digital ni WORM.
- Persistencia local; sin coordinación de escritores concurrentes. Usar un solo proceso escritor.

## Sprint 5.5 — pipeline y evaluación
- Pipeline: validación -> lookups acotados read-only -> triage determinista.
- Selectores derivados exclusivamente de `event_id` validados.
- Golden sintético de 50 casos: 20 autenticación, 15 multi-host, 10 anomalías y 5 sin señal.
- Métricas: exactitud de status/prioridad, contrato HITL y trazabilidad de evidencia.
- Es prueba de regresión funcional, no benchmark de detección en producción.

## Ejecución
```bash
python -m pytest -q tests/test_agent_review_audit.py
python -m pytest -q tests/test_agent_pipeline_eval.py
python -m pytest -q
python -c "from evals.golden_soc import evaluate_golden_cases; print(evaluate_golden_cases())"
```

## Criterios de aceptación
1. Reporte original conserva `human_validation.decision=pending`.
2. Cada decisión se liga al hash del reporte y contiene revisor, justificación y UTC.
3. Transiciones inválidas rechazadas.
4. Integridad detecta manipulación y eliminación/reordenamiento.
5. Golden >=50 y reproducible.
6. 100% de evidencia pertenece al caso.
7. 100% de reportes mantienen HITL obligatorio.
8. Suite completa pasa en rama de integración.
9. Sin shell, red, API remota, active response ni cambios de infraestructura.

## Validación de integración

- Rama: `etapa5/sprint-5.2-readonly-tools`.
- Pruebas focalizadas:
  - `python -m pytest -q tests/test_agent_review_audit.py`: 13 passed.
  - `python -m pytest -q tests/test_agent_pipeline_eval.py`: 4 passed.
- Suite completa: `python -m pytest -q`: 113 passed.
- Golden: 50 casos; status accuracy, priority accuracy, HITL schema y trazabilidad: 1.0; `passed=true`.
- Entorno: Python 3.12.3, pytest 9.2.0.
- La validación también normaliza IDs al construir la copia del caso, y rechaza tipos malformados en correlaciones, reportes de revisión y registros de auditoría.
- Resultado: Sprints 5.4 y 5.5 validados en laboratorio; no es una validación de producción.

## Límites
- Dataset sintético construido a partir de reglas del laboratorio; requiere casos externos adjudicados.
- No se reporta precision/recall de detección con este golden funcional.
- SHA-256 no sustituye firma, control de acceso, WORM ni almacenamiento externo.
- La escritura concurrente no está coordinada. La eliminación de registros finales no puede detectarse sin un checkpoint externo.
- Aceptación de laboratorio no implica producción.
