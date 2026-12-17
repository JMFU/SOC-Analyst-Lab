# Etapa 4 — Machine Learning para anomalías

## Objetivo
Evaluar si los métodos no supervisados aportan señal adicional frente a un baseline determinista, sin sustituir las reglas SOC ni ejecutar acciones de respuesta.

## Componentes
- `src/analytics/anomaly.py`: agregación temporal, baseline, Isolation Forest, detector estadístico robust-z, métricas y explicaciones.
- `evals/datasets/soc_anomaly_synthetic_v1.csv`: 160 ventanas sintéticas etiquetadas, generadas con semilla `20261217`.
- `generate_dataset.py`: genera de forma reproducible el dataset y asigna un identificador por evento representado.
- `tests/test_anomaly.py`: pruebas de agregación, trazabilidad, baseline, detector estadístico y reproducibilidad.
- `notebooks/lab_05_ml_anomalias_colab.ipynb`: ejecución guiada en Colab.

## Diseño y distribución del dataset

Las 160 ventanas se construyen por escenarios: 80 normales rutinarias, 40 normales de actividad alta, 24 anomalías sutiles y 16 anomalías evidentes. La etiqueta binaria resulta en 120 ventanas normales y 40 anómalas (25%). Esa prevalencia es una **decisión experimental fija** para este ejercicio y facilita comparar los métodos; no estima ni representa la prevalencia de incidentes en un SOC real.

Las clases se solapan deliberadamente: la actividad normal alta puede tener más eventos, fallos, usuarios y destinos que una anomalía sutil. Ninguna característica individual tiene rangos de clase disjuntos. `scenario` es metadato descriptivo y, al igual que `is_anomaly`, no forma parte de `FEATURE_COLUMNS`.

Rangos observados en la versión generada (normal / anomalía): `event_count` 1–30 / 4–32; `failed_count` 0–6 / 2–17; `unique_users` 1–7 / 2–10; `unique_destinations` 1–8 / 2–9; `unique_event_types` 1–5 / 1–5; `failure_ratio` 0–0.75 / 0.1111–1; `severity_max` 1–11 / 2–12. La superposición de rangos reduce la posibilidad de separar las clases con un único umbral, pero no pretende reproducir las distribuciones de datos reales.

Las relaciones aritméticas se mantienen por ventana:

- `event_count` es positivo y `0 <= failed_count <= event_count`.
- `failure_ratio = failed_count / event_count` (redondeado a cuatro decimales).
- Los usuarios, destinos y tipos de evento distintos no superan el número de eventos.
- `event_ids` contiene un identificador por cada evento contado.

El dataset es sintético y basado en escenarios, no una muestra aleatoria de telemetría ni un benchmark representativo. Sus distribuciones y etiquetas son supuestos pedagógicos; no deben interpretarse como prevalencia, rendimiento esperado o evidencia de detección en producción.

## Contrato de datos
La entrada a `extract_window_features` debe usar el esquema normalizado de Etapa 2: `timestamp`, `source_ip`, `username`, `destination_ip`, `event_type`, `outcome`, `severity` y `event_id`.
Las ventanas se agrupan por IP de origen y bloque UTC de cinco minutos. Se conservan los `event_ids` para volver a la evidencia original. Los campos de etiqueta no forman parte de `FEATURE_COLUMNS`.

## Métodos comparados
1. Baseline determinista: alerta si `failed_count >= 5`, `unique_users >= 5` o `unique_destinations >= 5`.
2. Isolation Forest: 200 árboles, contaminación 0.10, semilla 42; se ajusta únicamente con ventanas normales del subconjunto de entrenamiento.
3. Robust Z: puntuación máxima de desviación absoluta por MAD robusta, ajustada únicamente con ventanas normales del entrenamiento; umbral 3.5.

Se usa partición estratificada 70/30 con semilla fija. El conjunto de prueba no interviene en el ajuste. Métricas: precision, recall, F1 y matriz de confusión [TN, FP; FN, TP].

### Benchmark reproducible del dataset v1

El resultado íntegro, con configuración, versiones del entorno y SHA-256 del dataset, está versionado en [`evals/results/anomaly_benchmark_v1.json`](../evals/results/anomaly_benchmark_v1.json).

Configuración: 160 filas; partición estratificada 70/30 (`random_state=42`), 112 entrenamiento y 48 prueba (36 normales, 12 anomalías); Isolation Forest con 200 árboles y `contamination=0.10`. Ambos métodos estadísticos se ajustan solo con las 84 ventanas normales del conjunto de entrenamiento. El entorno de referencia fue Python 3.12, NumPy 2.5.5, pandas 3.1.2 y scikit-learn 1.10.0. Resultados:

| Método | Matriz [ [TN, FP], [FN, TP] ] | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Baseline determinista | `[[30, 6], [1, 11]]` | 0.647 | 0.917 | 0.759 |
| Isolation Forest | `[[32, 4], [3, 9]]` | 0.692 | 0.750 | 0.720 |
| Robust Z | `[[35, 1], [5, 7]]` | 0.875 | 0.583 | 0.700 |

En esta partición, el baseline determinista obtiene el mayor recall y F1; Robust Z obtiene mayor precision con menor recall. No se fuerza ni se espera que ML supere al baseline: el resultado es una observación reproducible sobre este conjunto sintético y esta semilla, no una conclusión general sobre SOC ni una estimación de rendimiento real.

## Limitaciones
- La prevalencia de 25% es elegida para el experimento y no representa la prevalencia operativa de anomalías.
- El dataset es sintético y deliberadamente acotado; no representa la diversidad, dependencia temporal ni ruido de un SOC real.
- La partición aleatoria no modela deriva temporal. Para producción se requeriría validación temporal y datos autorizados adjudicados por analistas.
- `severity_max` depende de la semántica del origen; no es una escala universal entre SIEMs.
- Isolation Forest y Robust Z producen señales de priorización, no incidentes confirmados.
- Las métricas no justifican automatizar bloqueos, aislamientos ni cambios de configuración.

## Ejecución
Desde la raíz del repositorio:

```bash
python -m pip install -r requirements.txt
python generate_dataset.py
python run_anomaly_benchmark.py
python -m pytest -q
```

El script regenera `evals/results/anomaly_benchmark_v1.json` y registra el SHA-256 del dataset utilizado para mantener trazabilidad. En Colab, ejecutar el notebook o el mismo script desde la raíz del repositorio.

## Criterios de aceptación
- [ ] Dataset con al menos 50 ventanas, ambas clases y procedencia sintética documentada.
- [ ] Relaciones aritméticas verificadas y rangos de características parcialmente solapados entre clases.
- [ ] Features calculadas desde eventos normalizados y trazabilidad mediante `event_ids`.
- [ ] Etiquetas excluidas de las variables predictoras.
- [ ] Baseline y dos métodos ML/estadísticos comparados en el mismo test hold-out.
- [ ] Métricas reproducibles y matriz de confusión para cada método.
- [ ] Tests completos del repositorio pasan en Colab.
- [ ] No hay respuesta activa ni afirmaciones de rendimiento en producción.

**Estado:** implementación propuesta; pendiente de ejecución integral por el usuario en Colab y revisión de resultados.
