# SOC Analyst Lab — Nivel 2 | FDE Portfolio

Laboratorio incremental de ingeniería SOC con Python y Google Colab, diseñado para demostrar competencias de **Forward Deployed Engineer (FDE)**: integración de sistemas, análisis de datos operativos, fiabilidad, seguridad, evaluación cuantitativa y comunicación con stakeholders.

> **Estado del proyecto:** base documental FDE. Las etapas técnicas se validan por separado. No se declara una etapa terminada hasta que sus pruebas, evidencias y criterios de aceptación hayan sido ejecutados y registrados.

## 1. Caso de uso y objetivo

Construir un flujo reproducible que reciba eventos de seguridad heterogéneos, los normalice, detecte patrones sospechosos, correlacione señales y genere evidencia útil para que un analista humano priorice la investigación.

El laboratorio **no es un SOC de producción** y no sustituye el criterio del analista. Su objetivo es demostrar, en un entorno controlado, cómo se diseña y evalúa un flujo de análisis seguro.

### Usuario objetivo

- Analista SOC Tier 1 / Tier 2 que necesita priorizar alertas y reunir evidencia.
- Responsable técnico que necesita entender cobertura, limitaciones y trazabilidad.
- Stakeholder que necesita conocer el impacto operativo y los riesgos de automatización.

### Hipótesis de valor

Una canalización con normalización, reglas deterministas, correlación y enriquecimiento controlado puede reducir el trabajo manual de clasificación sin ocultar incertidumbre ni convertir señales en incidentes confirmados.

No se afirmará un porcentaje de ahorro, precisión o reducción de falsos positivos hasta medirlo con un conjunto de evaluación etiquetado. La línea base y los objetivos se documentan en [`docs/BUSINESS_CASE.md`](docs/BUSINESS_CASE.md).

## 2. Principios de diseño y seguridad

- **Evidencia primero:** cada alerta debe conservar los eventos que la originaron, marcas temporales, regla y parámetros aplicados.
- **Alerta no equivale a incidente:** los resultados describen actividad potencial y requieren validación humana.
- **Sin respuesta automática:** no se bloquean IP, aíslan endpoints, cierran tickets ni modifican controles.
- **Separación determinista/probabilística:** parsing, validación, reglas y correlaciones críticas se implementan de forma determinista. Un LLM, si se incorpora en una etapa posterior, solo podrá resumir o asistir bajo contrato de salida validado.
- **Datos autorizados:** usar datos sintéticos, públicos con licencia compatible o explícitamente autorizados.
- **Privacidad por defecto:** no subir credenciales, tokens, logs privados ni datos personales identificables.
- **Degradación segura:** ante datos inválidos, timeout o indisponibilidad de una fuente, registrar el fallo y continuar solo si la integridad del resultado lo permite.
- **Supervisión humana:** toda acción con efecto sobre sistemas requiere aprobación explícita fuera del alcance automatizado de este laboratorio.

## 3. Arquitectura objetivo

```mermaid
flowchart TD
    A[Eventos: JSON / Syslog / Wazuh] --> B[Ingesta y validación]
    B --> C[Normalización]
    C --> D[Detecciones deterministas]
    D --> E[Correlación]
    E --> F[Enriquecimiento contextual]
    F --> G[Alerta estructurada + evidencia]
    G --> H[Revisión humana]
    H --> I[Reporte y auditoría]
    J[Golden dataset] --> K[Evaluación automatizada]
    C --> K
    D --> K
    E --> K
    G --> K
```

El diagrama representa la arquitectura objetivo; los componentes se habilitan por etapas. No implica que todas las integraciones estén implementadas hoy.

## 4. Roadmap

| Etapa | Alcance | Evidencia de salida |
|---|---|---|
| 0 | Preparación del repositorio y entorno | Estructura, dependencias y prueba de humo |
| 1 | Detección avanzada y mapeo MITRE ATT&CK | Reglas, evidencia y pruebas |
| 2 | Normalización y correlación | Esquema común, validación y correlaciones |
| 3 | Integración Wazuh | Adaptador de solo lectura y fixtures |
| 4 | Machine learning para anomalías | Baseline, evaluación y análisis de errores |
| 5 | Agente SOC supervisado | Herramientas acotadas, salida estructurada y HITL |
| 6 | Seguridad adversarial | Prompt injection, abuso de herramientas y robustez |
| 7 | Evaluación y portafolio | Scorecard A+, benchmark, demo y documentación |

**Regla de avance:** cada etapa debe pasar sus pruebas técnicas y actualizar las evidencias del scorecard antes de iniciar la siguiente.

## 5. Estructura esperada

```text
.
├── README.md
├── requirements.txt
├── notebooks/
├── src/
│   ├── ingestion/
│   ├── detection/
│   ├── correlation/
│   ├── analytics/
│   └── agent/
├── tests/
├── data/
│   ├── raw/          # datos locales; no versionar datos sensibles
│   ├── processed/
│   └── samples/      # solo muestras sintéticas/autorizadas
├── evals/
│   ├── datasets/
│   ├── expected/
│   └── results/
├── reports/
└── docs/
    ├── BUSINESS_CASE.md
    ├── EVALUATION_PROTOCOL.md
    └── FDE_A_PLUS_SCORECARD.md
```

La estructura real puede evolucionar; este árbol describe la organización objetivo y no garantiza que todas las carpetas ya existan.

## 6. Reproducibilidad

Desde la raíz del repositorio:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

En Google Colab, clona el repositorio y ejecuta los comandos equivalentes en una celda. Registra versión de Python, dependencias, commit, configuración y semilla cuando aplique.

## 7. Evaluación FDE A+

El estándar y las reglas de puntuación están en:

- [`docs/FDE_A_PLUS_SCORECARD.md`](docs/FDE_A_PLUS_SCORECARD.md): 20 criterios, ponderaciones y bloqueos críticos.
- [`docs/BUSINESS_CASE.md`](docs/BUSINESS_CASE.md): usuario, problema, KPI y modelo de valor.
- [`docs/EVALUATION_PROTOCOL.md`](docs/EVALUATION_PROTOCOL.md): dataset, métricas, benchmark y reproducibilidad.

La puntuación no se asigna por promesas en el README: cada criterio requiere una evidencia verificable (test, reporte, fixture, configuración, demo o documentación respaldada por ejecución).

## 8. Estado de validación

Actualizar esta tabla únicamente después de ejecutar y conservar evidencia:

| Área | Estado | Evidencia |
|---|---|---|
| Base documental FDE | En preparación | Documentos de `docs/` |
| Etapa 0 | Por revalidar en el entorno objetivo | Resultado de `pytest` y commit |
| Etapa 1 | Por revalidar en el entorno objetivo | Suite de detección y reporte |
| Etapa 2 | Por revalidar en el entorno objetivo | Suite de normalización/correlación |
| Etapas 3–7 | Pendientes | No aplica |

No presentar una prueba local aislada como validación integral del repositorio remoto.

## 9. Política de datos y secretos

- Mantener secretos en variables de entorno o almacenes de secretos del entorno.
- Incluir `.env` y datos privados en `.gitignore`.
- No copiar logs reales a issues, notebooks públicos, capturas o demos.
- Documentar fuente, licencia, fecha, transformaciones y limitaciones de cada dataset.
- Para ejemplos, preferir datos sintéticos reproducibles.

## 10. Limitaciones conocidas

- Los datos sintéticos no reproducen toda la complejidad ni distribución de un SOC real.
- Una correlación temporal o una IP compartida no demuestra por sí sola movimiento lateral ni compromiso.
- Las etiquetas de evaluación pueden contener ambigüedad; registrar adjudicación y desacuerdos.
- Los resultados de laboratorio no equivalen a métricas de producción ni a un SLA empresarial.
- No se ejecutan acciones de contención ni cambios en infraestructura.
