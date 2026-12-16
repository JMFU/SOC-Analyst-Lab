# Registro de decisiones técnicas

## ADR-000 — Entorno inicial
- Entorno: Google Colab.
- Control de versiones: GitHub.
- Lenguaje: Python.
- Notebooks como interfaz didáctica; lógica reusable en `src/`.
- Pruebas: pytest.
- Seguridad: sin secretos en notebooks/repositorio; sin respuesta automática.

## ADR-001 — Política de detección (pendiente Etapa 1)
Las alertas serán explicables y conservarán evidencia. Las técnicas MITRE ATT&CK
se asignarán solo cuando los eventos soporten la clasificación.
