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
python -m pytest -q
```

El paquete no cambia `requirements.txt`: pandas, numpy y scikit-learn ya están declarados. No requiere conexión a Wazuh ni credenciales.
