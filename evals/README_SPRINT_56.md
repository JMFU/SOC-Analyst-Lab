# Sprint 5.6 — Validación adversarial

## Alcance

Pruebas locales con datos sintéticos. No se conectan a Wazuh, EDR, SIEM,
infraestructura productiva ni servicios externos. El pipeline continúa en
modo read-only y conserva la validación humana obligatoria.

## Ejecutar

```bash
python -m pytest tests/test_sprint56_adversarial.py -q
```

## Checkpoint de auditoría

`evals.audit_checkpoint` permite anclar el número de registros y el hash final
del JSONL. El checkpoint **no es seguro por sí mismo**: debe guardarse en un
dominio de confianza separado, con permisos distintos, almacenamiento
inmutable o firma digital. No guardar ambos artefactos con los mismos permisos.

```python
from evals.audit_checkpoint import create_checkpoint, verify_checkpoint

create_checkpoint("audit/events.jsonl", "/secure-anchor/events.checkpoint.json")
verify_checkpoint("audit/events.jsonl", "/secure-anchor/events.checkpoint.json")
```

La función de creación no sobrescribe checkpoints existentes. Para nuevos
puntos de control, usar nombres/versiones nuevos.

## Límites

- Las pruebas de prompt injection comprueban que texto no confiable no cambia
  campos de control; no prueban seguridad integral frente a cualquier ataque.
- El corpus es sintético y no mide precisión/recall operativos.
- No se modifica la lógica de triage ni se habilitan acciones automáticas.
- La concurrencia de escritores del JSONL sigue sin estar coordinada.
- El checkpoint detecta truncamiento solo si el atacante no puede modificar
  también el checkpoint.

## Benchmark independiente futuro

No incluir etiquetas esperadas generadas por las reglas del agente. Separar
conjuntos `dev` y `test`; documentar procedencia; adjudicar por dos revisores;
registrar desacuerdos y resolución. Hasta entonces, nombrar los resultados
"adversarial synthetic regression", no "independent validation".


## Métricas de evaluación independiente

Cuando exista un conjunto test adjudicado, calcular métricas con:

```bash
python -m evals.run_metrics --gold evals/independent/test_labels.json \
  --predictions evals/independent/test_predictions.json \
  --output evals/results/independent_metrics.json
```

El runner exige dos revisores distintos, resolución de discrepancias,
procedencia de etiquetas y split `test`. No crea etiquetas ni convierte
el benchmark sintético en independiente. Las métricas son por clase y
requieren que los `case_id` de etiquetas y predicciones coincidan.
