# Aplicación Sprint 5.6

Base: `63e7d407f020b36cd9bbe9d266ec709229d118c3`

## Archivos nuevos

- `tests/test_sprint56_adversarial.py`
- `evals/audit_checkpoint.py`
- `evals/adversarial_schema.json`
- `evals/README_SPRINT_56.md`
- `.github/workflows/soc-adversarial.yml`

## Integración

1. Crear rama `etapa5/sprint-5.6-adversarial` desde el commit base.
2. Copiar los archivos del paquete respetando rutas.
3. Ejecutar `python -m pytest -q`.
4. Ejecutar `python -m pytest tests/test_sprint56_adversarial.py -q`.
5. Revisar cualquier fallo contra el comportamiento actual antes de cambiar producción.
6. Publicar el reporte de CI y el SHA del commit.

## Integración local

- Rama: `etapa5/sprint-5.6-adversarial`, creada desde el commit base indicado.
- Pruebas adversariales: 33 passed.
- Pruebas de métricas independientes: 7 passed.
- Suite completa: 153 passed.
- El runner de métricas valida IDs de caso duplicados y genera JSON parseable;
  las métricas independientes siguen requiriendo metadatos de adjudicación.

## No declarar todavía

No declarar validación independiente, calidad de detección en producción,
resistencia integral a prompt injection ni seguridad del audit log frente a
administradores con acceso al checkpoint.
