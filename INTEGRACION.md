# Integración del sprint 5.4–5.5

1. Descomprime el ZIP en la raíz de `JMFU/SOC-Analyst-Lab`, conservando las rutas.
2. Revisa `src/agent/__init__.py`; debe mantener las exportaciones existentes de 5.1–5.3.
3. Instala dependencias del proyecto.
4. Ejecuta:
   ```bash
   python -m pytest -q tests/test_agent_review_audit.py
   python -m pytest -q tests/test_agent_pipeline_eval.py
   python -m pytest -q
   python -m evals.run_golden_soc
   ```
5. Conserva salida, commit y versión de Python como evidencia.

No marques 5.4–5.5 como aceptados hasta que la suite completa pase en la rama integrada.
El test local ejecutado durante la preparación cubrió solo revisión/auditoría (9 pruebas).
La compilación sintáctica de los módulos nuevos pasó. Pipeline/golden deben validarse
contra los módulos reales del repositorio al integrarse.

El registro de auditoría requiere un solo proceso escritor. Su cadena SHA-256 detecta
alteraciones ordinarias, pero no sustituye almacenamiento WORM, firma digital o controles
de acceso frente a un administrador malicioso.
