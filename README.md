# SOC-Agent

Aplicación web con arquitectura multiagente para agilizar el triage de alertas SOC.

## Arquitectura Multiagente
1. **Orchestrator (`backend/agents/orchestrator.py`)**: Coordina el flujo secuencial, mide latencia y registra trazabilidad en SQLite.
2. **Collector (`backend/agents/collector.py`)**: Extrae IoCs (IP, dominios, URLs, hashes) y consulta **VirusTotal**, **AbuseIPDB** y **AlienVault OTX** (con modo simulado determinista si no se configuran API keys).
3. **Analyst (`backend/agents/analyst.py`)**: Clasifica la alerta, correlaciona tácticas/técnicas MITRE ATT&CK y construye evidencias clave.
4. **Prioritizer (`backend/agents/prioritizer.py`)**: Calcula riesgo (`0-100`), confianza, severidad y prioridad (`P1-P4`).
5. **Mitigation Advisor (`backend/agents/mitigation_advisor.py`)**: Genera recomendaciones accionables sin ejecutar acciones reales.

## Ejecución rápida

```bash
pip install -r requirements.txt
uvicorn backend.api.main:app --reload
```

Abrir en el navegador: `http://127.0.0.1:8000`

## Pruebas

```bash
pytest
```
