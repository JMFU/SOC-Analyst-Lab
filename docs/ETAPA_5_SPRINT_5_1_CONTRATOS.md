# Etapa 5 — Sprint 5.1: contratos y validación

## Objetivo

Definir contratos explícitos para recibir un caso de investigación y validar
el reporte producido por el futuro agente SOC supervisado.

## Archivos

- `src/agent/schemas.py`: versión del esquema y enumeraciones permitidas.
- `src/agent/validator.py`: validación local de entrada y salida.
- `tests/test_agent_validator.py`: pruebas unitarias de contratos.

## Contrato de entrada

Un caso requiere `case_id` y una lista no vacía de eventos. Cada evento debe
contener `event_id`, `timestamp`, `source`, `event_type` y `outcome`.

Reglas:
- `event_id` debe ser único dentro del caso.
- `timestamp` debe ser ISO-8601 e incluir zona horaria.
- Los campos extra se preservan para no perder evidencia del origen.
- Los textos de logs son datos no confiables; no se interpretan como instrucciones.
- No se exige que `source_ip` o `username` existan: algunos eventos válidos
  carecen de identidad de red o cuenta.

## Contrato de salida

El reporte incluye versión de esquema, hipótesis, prioridad, confianza,
evidencias, señales, técnicas MITRE, limitaciones, recomendaciones y estado
de validación humana.

Reglas:
- La evidencia solo puede referenciar `event_id` recibidos en el caso.
- La decisión humana debe iniciar como `pending`.
- `human_validation.required` debe ser `true`.
- No se inventan revisor ni timestamp mientras la decisión esté pendiente.
- Prioridad y confianza tienen vocabularios cerrados.
- `status` distingue revisión requerida de evidencia insuficiente.

## Seguridad y límites

Este sprint no implementa herramientas, llamadas a red, ejecución de comandos,
persistencia, LLM ni respuesta activa. La validación de contratos no demuestra
por sí sola que el agente completo sea seguro.

## Ejecución

Desde la raíz del repositorio:

```bash
python -m pytest -q tests/test_agent_validator.py
python -m pytest -q
```

## Criterios de aceptación

- [ ] Los contratos se importan desde `src.agent`.
- [ ] Todas las pruebas del Sprint 5.1 pasan.
- [ ] La suite completa del repositorio pasa.
- [ ] El notebook posterior usa estos mismos contratos sin duplicar validaciones.
- [ ] Se registra commit, entorno y salida íntegra de pytest.

**Estado:** implementación del Sprint 5.1 preparada; pendiente de ejecución en
el repositorio integrado y revisión de resultados en Colab.
