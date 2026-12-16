# SOC Analyst Lab — Nivel 2

Laboratorio incremental de análisis SOC con Python y Google Colab.
El proyecto parte del laboratorio de fundamentos (Nivel 1) y evoluciona hacia
detección basada en evidencia, correlación, integración SIEM, analítica y un
agente SOC supervisado.

## Principios
- Solo datos propios, sintéticos o fuentes autorizadas.
- Detección != confirmación de incidente.
- No se bloquean IPs ni se ejecutan acciones de respuesta automáticamente.
- Las alertas deben conservar evidencia, regla, ventana temporal y severidad.
- Los notebooks consumen funciones de `src/`; la lógica no se duplica en celdas.

## Estructura
```text
notebooks/       Laboratorios ejecutables en Colab
src/             Código reutilizable del proyecto
  ingestion/     Lectura y validación de eventos
  detection/     Reglas de detección
  correlation/   Correlación entre eventos
  analytics/     Métricas y evaluación
  agent/          Agente SOC supervisado (etapa posterior)
data/            Datos locales; no subir datos sensibles
  raw/ processed/ samples/
tests/           Pruebas automatizadas
reports/         Reportes generados
docs/            Decisiones y documentación
```

## Inicio rápido: Google Colab + GitHub
1. Crea un repositorio vacío en GitHub llamado `SOC-Analyst-Lab`.
2. Descarga y descomprime este paquete.
3. Sube el contenido a la raíz del repositorio (incluida la carpeta `.github`, si aparece).
4. En Colab abre `notebooks/00_inicio_colab.ipynb` desde GitHub, o crea un notebook nuevo.
5. Ejecuta las celdas de instalación y clonación del notebook de inicio.
6. Ejecuta `notebooks/lab_01_fundamentos_soc.ipynb` para comprobar la línea base.

## Ejecución de pruebas
En Colab, desde la raíz del repositorio:
```bash
!pip -q install -r requirements.txt
!python -m pytest -q
```

## Política de datos
No versionar credenciales, tokens, archivos PCAP privados, logs reales con datos
personales ni datasets con licencia incompatible. Los datos de `data/` se
mantienen fuera de Git salvo muestras sintéticas explícitamente aprobadas.

## Estado
- [x] Etapa 0: estructura y entorno reproducible
- [ ] Etapa 1: detección avanzada y mapeo ATT&amp;CK
- [ ] Etapa 2: normalización y correlación
- [ ] Etapa 3: integración Wazuh
- [ ] Etapa 4: machine learning
- [ ] Etapa 5: agente SOC supervisado
- [ ] Etapa 6: seguridad adversarial del agente
- [ ] Etapa 7: evaluación final
