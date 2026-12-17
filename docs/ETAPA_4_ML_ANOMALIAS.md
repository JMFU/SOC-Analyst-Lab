# Etapa 4 — Machine Learning para anomalías

## Objetivo
Evaluar si los métodos no supervisados aportan señal adicional frente a un baseline determinista, sin sustituir las reglas SOC ni ejecutar acciones de respuesta.

## Componentes
- `src/analytics/anomaly.py`: agregación temporal, baseline, Isolation Forest, detector estadístico robust-z, métricas y explicaciones.
- `evals/datasets/soc_anomaly_synthetic_v1.csv`: 160 ventanas sintéticas etiquetadas (120 normales, 40 anomalías), generadas con semilla `20261217`.
- `tests/test_anomaly.py`: pruebas de agregación, trazabilidad, baseline, detector estadístico y reproducibilidad.
- `notebooks/lab_05_ml_anomalias_colab.ipynb`: ejecución guiada en Colab.

## Contrato de datos
La entrada a `extract_window_features` debe usar el esquema normalizado de Etapa 2: `timestamp`, `source_ip`, `username`, `destination_ip`, `event_type`, `outcome`, `severity` y `event_id`.
Las ventanas se agrupan por IP de origen y bloque UTC de cinco minutos. Se conservan los `event_ids` para volver a la evidencia original. Los campos de etiqueta no forman parte de `FEATURE_COLUMNS`.

## Métodos comparados
1. Baseline determinista: alerta si `failed_count >= 5`, `unique_users >= 5` o `unique_destinations >= 5`.
2. Isolation Forest: 200 árboles, contaminación 0.10, semilla 42; se ajusta únicamente con ventanas normales del subconjunto de entrenamiento.
3. Robust Z: puntuación máxima de desviación absoluta por MAD robusta, ajustada únicamente con ventanas normales del entrenamiento; umbral 3.5.

Se usa partición estratificada 70/30 con semilla fija. El conjunto de prueba no interviene en el ajuste. Métricas: precision, recall, F1 y matriz de confusión [TN, FP; FN, TP].

## Limitaciones
- El dataset es sintético y deliberadamente sencillo; no representa la prevalencia, diversidad ni ruido de un SOC real.
- La partición aleatoria no modela deriva temporal. Para producción se requeriría validación temporal y datos autorizados adjudicados por analistas.
- `severity_max` depende de la semántica del origen; no es una escala universal entre SIEMs.
- Isolation Forest y Robust Z producen señales de priorización, no incidentes confirmados.
- Las métricas no justifican automatizar bloqueos, aislamientos ni cambios de configuración.

## Ejecución
Desde la raíz del repositorio:

```bash
python -m pip install -r requirements.txt
python generate_dataset.py
python -m pytest -q
```

En Colab, ejecutar el notebook. Registrar commit, versiones, semilla, número de filas y salida íntegra del benchmark.

## Criterios de aceptación
- [ ] Dataset con al menos 50 ventanas, ambas clases y procedencia sintética documentada.
- [ ] Features calculadas desde eventos normalizados y trazabilidad mediante `event_ids`.
- [ ] Etiquetas excluidas de las variables predictoras.
- [ ] Baseline y dos métodos ML/estadísticos comparados en el mismo test hold-out.
- [ ] Métricas reproducibles y matriz de confusión para cada método.
- [ ] Tests completos del repositorio pasan en Colab.
- [ ] No hay respuesta activa ni afirmaciones de rendimiento en producción.

**Estado:** implementación propuesta; pendiente de ejecución integral por el usuario en Colab y revisión de resultados.
