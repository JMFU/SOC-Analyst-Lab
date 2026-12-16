# Business Case — SOC Alert Triage & Evidence Pipeline

## 1. Resumen ejecutivo

Este proyecto construye un flujo de análisis SOC que convierte eventos heterogéneos en señales normalizadas, correlacionadas y trazables para apoyar la priorización humana.

El producto del laboratorio no toma decisiones autónomas de contención. Su valor esperado es reducir trabajo repetitivo de preparación y contextualización, manteniendo la evidencia, la incertidumbre y el control del analista.

## 2. Usuario y contexto

**Usuario primario:** analista SOC Tier 1 / Tier 2.

**Usuarios secundarios:** líder SOC, responsable de seguridad, ingeniero de integración y stakeholder que evalúa el desempeño del proceso.

**Workflow objetivo:**

1. Recibir eventos de distintas fuentes.
2. Validar y normalizar campos.
3. Detectar patrones con reglas deterministas.
4. Correlacionar eventos en ventanas temporales.
5. Adjuntar contexto autorizado.
6. Presentar una señal con evidencia y limitaciones.
7. Permitir que un analista decida si escala o investiga.

## 3. Problema operativo e hipótesis

Los eventos pueden tener formatos distintos, campos ausentes, duplicados y ruido. El analista debe invertir tiempo en reconstruir contexto antes de decidir qué investigar.

**Hipótesis:** un pipeline reproducible de normalización, detección y correlación puede reducir el tiempo de preparación por alerta y mejorar la consistencia de la evidencia entregada al analista.

Esta hipótesis debe validarse experimentalmente. No se presupone que más alertas detectadas signifiquen mejor seguridad.

## 4. Alcance y exclusiones

### Incluido

- Ingesta de muestras sintéticas, públicas o autorizadas.
- Normalización y validación de eventos.
- Detección basada en reglas.
- Correlación temporal y contextual.
- Integración Wazuh de solo lectura en la etapa prevista.
- Analítica de anomalías como señal complementaria.
- Agente supervisado, si se demuestra que añade valor.
- Evaluación offline, pruebas adversariales y reportes.

### Excluido

- Bloqueo automático de IP o dominios.
- Aislamiento de endpoints.
- Ejecución de comandos remotos.
- Cierre automático de tickets o incidentes.
- Uso de datos reales de clientes sin autorización.
- Afirmaciones de SLA o rendimiento de producción basadas solo en datos sintéticos.

## 5. Métricas de éxito

No fijar cifras de mejora sin medir la línea base. La primera iteración debe obtener baseline y después definir metas.

| KPI | Definición propuesta | Unidad | Estado |
|---|---|---|---|
| Tiempo de preparación/triage | Tiempo desde que el analista recibe el evento hasta que dispone de contexto suficiente para decidir el siguiente paso | segundos/minutos por caso | Por medir |
| Precision | TP / (TP + FP) | proporción | Por medir |
| Recall | TP / (TP + FN) | proporción | Por medir |
| F1 | Media armónica de precision y recall | proporción | Por medir |
| Tasa de falsos positivos | FP / (FP + TN) | proporción | Por medir |
| Cobertura de evidencia | Alertas con referencias válidas a eventos / total de alertas | proporción | Por medir |
| Validez de esquema | Salidas válidas / salidas totales | proporción | Por medir |
| Tasa de degradación controlada | Fallos manejados sin crash ni resultado engañoso / fallos inducidos | proporción | Por medir |
| Latencia | Tiempo de procesamiento por caso; p50 y p95 | ms/segundos | Por medir |
| Coste unitario | Coste total de ejecución / alertas procesadas | moneda por 1,000 alertas | Por medir |

### Objetivos experimentales

Después de establecer la línea base, se fijarán objetivos para cada KPI. Cualquier objetivo numérico debe etiquetarse como meta de laboratorio, no como resultado observado.

## 6. Diseño de medición del valor

Comparar dos condiciones sobre los mismos casos:

- **Baseline manual o pipeline simple:** registrar el tiempo y los errores al preparar el contexto.
- **Pipeline propuesto:** registrar el tiempo, evidencia disponible, calidad de salida y fallos.

Controlar que ambos métodos reciban los mismos casos y la misma información disponible. Si participan personas, documentar instrucciones y posibles sesgos de medición.

No comparar únicamente velocidad: una salida rápida pero incorrecta, sin evidencia o con falsos positivos adicionales no representa mejora.

## 7. Trade-offs de arquitectura

| Componente | Enfoque preferido | Motivo |
|---|---|---|
| Parsing y normalización | Determinista | Reglas explícitas y reproducibles |
| Validación de datos | Determinista | Evita aceptar estructuras inválidas |
| Detección conocida | Reglas deterministas | Explicable, testeable y versionable |
| Correlación | Código determinista | Ventanas y condiciones auditables |
| Anomalías | Estadística/ML evaluado | Complementa reglas; no confirma incidentes |
| Resumen en lenguaje natural | LLM opcional y posterior | Solo si añade valor medible |
| Acciones de respuesta | Aprobación humana | Evita cambios no autorizados |

Un LLM no debe ser requisito para que el laboratorio funcione. Si se añade, no se le confiarán la validación, la autorización ni la ejecución de acciones.

## 8. Privacidad y despliegue

- Entorno inicial: local y Google Colab con datos sintéticos/autorizados.
- No transmitir logs privados a servicios externos.
- Si se incorpora un modelo remoto, definir explícitamente qué datos salen, qué se redacta, base legal/autorización, retención y controles del proveedor.
- Mantener secretos fuera del repositorio.
- Preferir enriquecimiento con fuentes públicas o fixtures locales para pruebas reproducibles.

## 9. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| Datos sintéticos poco representativos | Documentar límites y añadir datasets públicos autorizados |
| Falsos positivos | Golden dataset, métricas y revisión de errores |
| Correlación interpretada como compromiso | Etiquetas de actividad potencial y explicación de evidencia |
| Fuente externa no disponible | Timeout, cache/fixture y degradación explícita |
| Prompt injection en logs | Tratar el contenido de eventos como dato no confiable, nunca como instrucción |
| Sobreestimación del ROI | Medición pareada y separar hipótesis de resultados |
| Exposición de PII/secrets | Minimización, redacción y pruebas de privacidad |

## 10. Evidencia que debe producir el proyecto

- Diagrama de arquitectura y flujo.
- Dataset y etiquetas versionados.
- Resultados de benchmark reproducibles.
- Reporte de falsos positivos y falsos negativos.
- Evidencia de trazabilidad por alerta.
- Pruebas de degradación y seguridad adversarial.
- Demo de flujo y revisión humana.
- Limitaciones y decisiones técnicas documentadas.
