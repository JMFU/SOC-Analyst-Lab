# Paquete Etapa 4 — instrucciones de integración

Copia los archivos y carpetas de este paquete en la raíz de `JMFU/SOC-Analyst-Lab`, conservando las rutas:

- `src/analytics/__init__.py`
- `src/analytics/anomaly.py`
- `tests/test_anomaly.py`
- `evals/datasets/soc_anomaly_synthetic_v1.csv`
- `docs/ETAPA_4_ML_ANOMALIAS.md`
- `notebooks/lab_05_ml_anomalias_colab.ipynb`
- `generate_dataset.py`

No reemplaces archivos existentes. El dataset ya está incluido; `generate_dataset.py` permite regenerarlo de forma determinista.

Después, desde la raíz del repositorio:

```bash
python -m pip install -r requirements.txt
python generate_dataset.py
python run_anomaly_benchmark.py
python -m pytest -q
```

El paquete no cambia `requirements.txt`: pandas, numpy y scikit-learn ya están declarados. El reporte queda en `evals/results/anomaly_benchmark_v1.json`. No requiere conexión a Wazuh ni credenciales.

El dataset usa 160 ventanas y una prevalencia experimental fija del 25% (no representa la prevalencia real de un SOC). Incluye actividad normal alta y anomalías sutiles/evidentes con rangos de features superpuestos. `docs/ETAPA_4_ML_ANOMALIAS.md` documenta las relaciones aritméticas y resultados reproducibles del benchmark; el baseline puede superar a los métodos ML.
