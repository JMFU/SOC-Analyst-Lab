# FDE A+ Quality Gate — SOC Analyst Lab

**Versión:** 1.0
**Propósito:** evaluar si el repositorio constituye un artefacto de portafolio convincente para roles Forward Deployed Engineer (FDE), además de demostrar competencias SOC.

## 1. Reglas de calificación

Hay 20 criterios distribuidos en cinco dimensiones. Cada criterio recibe:

- **0 — No demostrado:** no existe implementación o evidencia suficiente.
- **0.5 — Parcial:** existe una implementación/documentación incompleta o no reproducible.
- **1 — Demostrado:** existe evidencia verificable y reproducible.

Puntuación por dimensión:

`Puntos de dimensión = peso × (suma de puntuaciones de sus criterios / número de criterios)`

Puntuación total = suma de las cinco dimensiones, sobre 100 puntos.

| Dimensión | Criterios | Peso |
|---|---:|---:|
| Discovery & Business Framing | 4 | 20 |
| Data & Systems Integration | 4 | 20 |
| Reliability, Guardrails & Safety | 5 | 25 |
| Quantitative Evals & Observability | 4 | 25 |
| Packaging & Executive Delivery | 3 | 10 |
| **Total** | **20** | **100** |

## 2. Checklist auditable

### A. Discovery & Business Framing — 20 puntos

- [ ] **A1. Usuario y workflow:** identifica usuario, contexto operativo, entrada, salida y decisión que se quiere apoyar. Evidencia: `BUSINESS_CASE.md` y workflow.
- [ ] **A2. Problema y línea base:** define el cuello de botella y mide la línea base con método y muestra. Evidencia: datos de baseline o declaración explícita de “pendiente de medir”.
- [ ] **A3. KPI y objetivo:** define métricas, unidad, fórmula, ventana de medición y objetivo experimental. Evidencia: tabla KPI con valores medidos separados de metas.
- [ ] **A4. Trade-offs y despliegue:** justifica lógica determinista frente a razonamiento probabilístico, privacidad, topología y restricciones de despliegue. Evidencia: decisiones arquitectónicas.

### B. Data & Systems Integration — 20 puntos

- [ ] **B1. Dataset realista:** utiliza datos públicos con licencia compatible o datos sintéticos con escenarios, etiquetas y procedencia documentados.
- [ ] **B2. Integración multi-fuente:** integra al menos dos fuentes distintas o demuestra un adaptador más un segundo contexto (por ejemplo, inventario de activos). Documenta límites y disponibilidad.
- [ ] **B3. Contrato de datos:** define esquema, tipos, campos obligatorios, normalización, validación y conservación de evidencia original.
- [ ] **B4. Degradación controlada:** maneja eventos malformados, campos faltantes, duplicados, timeout, rate limit y fuente indisponible sin fallar silenciosamente.

### C. Reliability, Guardrails & Safety — 25 puntos

- [ ] **C1. Validación estricta:** valida entradas y salidas con tipos/esquemas explícitos; rechaza o pone en cuarentena resultados inválidos.
- [ ] **C2. Grounding verificable:** cada conclusión relevante apunta a IDs de eventos, timestamps, campos o registros concretos. No inventa evidencia.
- [ ] **C3. Aprobación humana:** cualquier acción que cambie estado requiere autorización explícita; el modo por defecto es solo lectura/dry-run.
- [ ] **C4. Auditoría:** registra de forma consultable entrada relevante, versión de regla/prompt, herramienta, resultado, error y decisión/override humano, con minimización de datos.
- [ ] **C5. Seguridad adversarial:** incluye pruebas de prompt injection en contenido no confiable, manipulación de logs, entradas maliciosas y abuso de herramientas; documenta mitigaciones y resultados.

### D. Quantitative Evals & Observability — 25 puntos

- [ ] **D1. Golden dataset:** al menos 50 casos etiquetados, incluyendo positivos, benignos, ambiguos, malformados, truncados y adversariales. Documenta cómo se generaron y revisaron.
- [ ] **D2. Benchmark automatizado:** un comando reproducible ejecuta evaluación y genera resultados versionados; incluye baseline de comparación.
- [ ] **D3. Calidad de detección:** reporta precision, recall, F1, matriz de confusión y falsos positivos/falsos negativos, con definición de unidad de análisis.
- [ ] **D4. Operación y coste:** reporta latencia (incluido p50/p95 cuando la muestra lo permita), errores, throughput y coste por unidad. Si no hay LLM, coste de inferencia LLM = 0 y se reportan recursos/tiempo de cómputo pertinentes.

### E. Packaging & Executive Delivery — 10 puntos

- [ ] **E1. Reproducción limpia:** instalación y ejecución desde entorno limpio con versiones, comandos, datos de ejemplo y pruebas documentadas.
- [ ] **E2. Comunicación técnica:** diagrama de arquitectura, decisiones, limitaciones, modelo de privacidad y guía de operación.
- [ ] **E3. Demo ejecutiva:** demo de 2–3 minutos que muestre flujo completo, evidencia, un caso límite y una acción insegura que el sistema rechaza o deja pendiente de aprobación.

## 3. Escala

| Puntuación | Nivel | Interpretación |
|---:|---|---|
| 95–100 | A+ | Artefacto insignia, listo para entrevista técnica y walkthrough. |
| 90–94.9 | A | Muy sólido; brechas menores. |
| 80–89.9 | B | Buen proyecto, faltan pruebas o evidencia importante. |
| 70–79.9 | C | Prototipo funcional, validación limitada. |
| 0–69.9 | D | Requiere trabajo estructural. |

## 4. Bloqueos críticos para A+

Aunque la puntuación alcance 95, **no se concede A+** si alguno de estos controles falla:

1. No hay aprobación humana para acciones con efecto sobre sistemas.
2. Las conclusiones no se pueden rastrear a evidencia de entrada.
3. Se exponen secretos o datos personales no autorizados.
4. No se puede reproducir el benchmark o no se conserva la versión del dataset/código.
5. El agente puede tratar instrucciones contenidas en logs, correos, User-Agent u otros datos no confiables como instrucciones de sistema.

Un bloqueo crítico no implica necesariamente que el proyecto sea inútil; significa que no supera el umbral A+ hasta corregirse.

## 5. Reglas de evidencia

- Un checkbox solo se marca si existe un artefacto verificable.
- Un README que afirma “seguro”, “preciso” o “rápido” no constituye evidencia por sí solo.
- Los resultados deben incluir fecha, commit, entorno, configuración, dataset/versionado y comando utilizado.
- Distinguir **implementado**, **probado**, **medido** y **validado en producción**. No son equivalentes.
- No inventar métricas de ROI ni extrapolar resultados sintéticos a producción.
- Registrar las limitaciones y los casos fallidos; ocultarlos invalida la evaluación.

## 6. Registro de evaluación

| Campo | Valor |
|---|---|
| Commit evaluado | Pendiente |
| Fecha | Pendiente |
| Evaluador | Pendiente |
| Versión del dataset | Pendiente |
| Entorno | Pendiente |
| Puntuación | Pendiente |
| Bloqueos críticos | Pendiente |
| Evidencias | Pendiente |
| Decisión | No evaluado |

## 7. Decisión de salida

- **A+ / A:** puede presentarse como caso de portafolio con sus limitaciones explícitas.
- **B / C:** presentar como prototipo o proyecto en desarrollo, indicando brechas.
- **D:** no usar todavía como artefacto principal de entrevista.

La calificación se refiere al artefacto y a la evidencia disponible, no a la capacidad general del candidato.
