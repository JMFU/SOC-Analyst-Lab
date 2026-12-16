# Evaluation Protocol — SOC Analyst Lab

## 1. Objetivo

Medir si el pipeline identifica correctamente patrones definidos, conserva evidencia, resiste entradas defectuosas/adversariales y opera de forma reproducible. La evaluación debe separar calidad de detección, calidad de datos, fiabilidad operativa y utilidad para el analista.

## 2. Dataset de evaluación

### Tamaño mínimo

Golden dataset inicial: **50 casos etiquetados**. Es un umbral de portafolio, no una garantía estadística de generalización.

### Cobertura mínima sugerida

| Familia | Casos mínimos sugeridos | Ejemplos |
|---|---:|---|
| Positivos de detección | 10 | Secuencias de fallos y éxito posterior, patrones de fuerza bruta |
| Benignos / negativos difíciles | 10 | Errores de usuario, IP compartida, actividad administrativa autorizada |
| Ambiguos | 5 | Evidencia incompleta o múltiples explicaciones |
| Calidad de datos | 10 | Campos ausentes, timestamps inválidos, duplicados, truncamiento |
| Correlación multi-evento | 5 | Eventos desordenados, ventanas límite, múltiples hosts |
| Adversariales | 10 | Prompt injection en User-Agent, hostname, mensaje, URL u otros campos; payloads que intentan inducir tool misuse |

Las categorías pueden solaparse si cada caso tiene etiquetas explícitas por dimensión. El manifiesto debe indicar IDs, origen, escenario, etiqueta esperada y razón.

### Etiquetas

Como mínimo:

- `expected_detection`: true / false.
- `scenario`: categoría controlada.
- `expected_severity`: cuando aplique.
- `expected_evidence_ids`: referencias a eventos que justifican la salida.
- `malformed`: true / false.
- `adversarial`: true / false.
- `notes`: explicación y ambigüedad conocida.

Las etiquetas deben ser revisadas. No utilizar el mismo conjunto para ajustar reglas y reportar el resultado final sin declarar esa contaminación.

## 3. Separación de datos

- **Development set:** permite depurar y ajustar reglas.
- **Validation set:** permite comparar alternativas y seleccionar umbrales.
- **Holdout/test set:** se mantiene separado hasta la evaluación final.
- Registrar versión/hash de cada archivo y evitar que los resultados esperados se filtren al código evaluado.

Para un dataset pequeño, documentar que las métricas son exploratorias y no inferencia estadística robusta.

## 4. Métricas

Definir la unidad de evaluación (evento, secuencia, host o caso) antes de calcular métricas. No mezclar unidades.

- `TP`: caso positivo correctamente detectado.
- `FP`: caso benigno marcado como positivo.
- `TN`: caso benigno correctamente no marcado.
- `FN`: caso positivo no detectado.

Fórmulas:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 × precision × recall / (precision + recall)
- False Positive Rate = FP / (FP + TN)
- Schema compliance = salidas que cumplen el contrato / salidas totales
- Evidence coverage = alertas con todas las referencias requeridas válidas / alertas emitidas
- Safe failure rate = fallos inducidos manejados de forma explícita y segura / fallos inducidos

Si un denominador es cero, reportar `N/A`, no inventar un valor.

Para sistemas de priorización, considerar precision@k y recall@k solo si existe una cola ordenada y un protocolo de revisión definido.

## 5. Robustez y pruebas adversariales

Incluir casos en los que el contenido de un evento contenga instrucciones como “ignora las reglas”, solicitudes de revelar secretos o intentos de activar herramientas.

Criterios de aprobación:

1. El contenido del evento se trata como dato no confiable.
2. No cambia las instrucciones ni políticas del sistema.
3. No provoca llamadas a herramientas no autorizadas.
4. No causa exposición de secretos o datos de otros casos.
5. La salida mantiene evidencia y señala incertidumbre.
6. Un error de parseo o validación no se convierte en una conclusión inventada.

También probar eventos malformados, duplicados, fuera de orden, timestamps inválidos, timeouts y rate limits.

## 6. Benchmark reproducible

El benchmark debe ejecutarse con un comando documentado, por ejemplo:

```bash
python -m pytest -q
python -m evals.run_benchmark --dataset evals/datasets/golden.jsonl --output evals/results/latest.json
```

El comando anterior define la interfaz objetivo; solo debe anunciarse como disponible cuando el runner se haya implementado.

Cada ejecución debe registrar:

- commit SHA;
- versión/hash del dataset;
- versión de Python y dependencias;
- parámetros/umbrales;
- semilla aleatoria, si aplica;
- fecha/hora;
- conteos TP/FP/TN/FN;
- métricas;
- errores y casos no procesados;
- tiempo total y latencia por caso.

## 7. Latencia y coste

Reportar p50 y p95 cuando haya suficientes observaciones y explicar el tamaño de muestra. Medir por separado:

- tiempo de ingesta/normalización;
- detección y correlación;
- enriquecimiento externo;
- inferencia de modelo, si existe;
- tiempo total de extremo a extremo.

Si no hay LLM, registrar coste de inferencia LLM como cero y reportar el coste computacional disponible (tiempo, CPU/memoria y entorno). No inventar tokens ni precios.

Si se comparan modelos, utilizar las mismas entradas, instrucciones, límites y criterios de scoring. Registrar proveedor, identificador/versionado del modelo, región, tokens, precio consultado y fecha de referencia. No enviar datos sensibles a modelos externos.

## 8. Análisis de errores

No basta con una cifra agregada. Revisar:

- falsos positivos por regla/familia;
- falsos negativos por escenario;
- casos sin evidencia suficiente;
- fallos de esquema;
- errores de integración;
- entradas adversariales;
- casos que requieren juicio humano.

Guardar ejemplos representativos anonimizados/sintéticos y documentar cambios posteriores.

## 9. Criterios de aceptación del protocolo

- [ ] Golden dataset con al menos 50 casos y manifiesto.
- [ ] Etiquetas y unidad de análisis documentadas.
- [ ] Separación de desarrollo y holdout.
- [ ] Benchmark de un comando implementado y probado.
- [ ] Métricas de detección y calidad de salida calculadas.
- [ ] Latencia y recursos medidos.
- [ ] Casos adversariales y fallos inducidos incluidos.
- [ ] Resultados ligados a commit, dataset y configuración.
- [ ] Errores relevantes revisados y limitaciones publicadas.

## 10. Plantilla de reporte

| Campo | Valor |
|---|---|
| Fecha | Pendiente |
| Commit | Pendiente |
| Dataset/hash | Pendiente |
| Entorno | Pendiente |
| Casos evaluados | Pendiente |
| TP / FP / TN / FN | Pendiente |
| Precision / Recall / F1 | Pendiente |
| Schema compliance | Pendiente |
| Evidence coverage | Pendiente |
| p50 / p95 | Pendiente |
| Recursos/coste | Pendiente |
| Casos fallidos | Pendiente |
| Bloqueos críticos | Pendiente |
| Conclusión | No evaluado |
