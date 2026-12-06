# SOC-Agent SIEM

Plataforma web de análisis y triage de alertas de ciberseguridad con arquitectura multiagente, pensada como herramienta de **asesoramiento** para analistas SOC. El sistema nunca ejecuta acciones reales sobre firewalls, cuentas ni infraestructura.

---

## Características principales

| Módulo | Descripción |
|---|---|
| Autenticación JWT + RBAC | Roles `admin` y `analyst`; sesiones con expiración; contraseñas con scrypt |
| Importación segura de alertas | JSON / CSV; validación de extensión, contenido y tamaño máximo configurable |
| Enriquecimiento de IoCs | VirusTotal, AbuseIPDB y AlienVault OTX; modo simulado si no hay API key |
| Análisis con LLM | OpenAI o Google Gemini con fallback a reglas estáticas |
| MITRE ATT&CK | Mapeo de tácticas y técnicas identificadas |
| Puntuación de riesgo | Escala 0-100; prioridades P1-P4 |
| Aprobación humana (RF-09) | Flujo de revisión con decisiones registradas en SQLite |
| Generación de reportes (RF-10) | Descarga en PDF y HTML por alerta |
| CORS seguro | Orígenes configurables por entorno (`development` / `production`) |
| Auditoría completa | Trazabilidad de agentes, decisiones e importaciones en SQLite |

---

## Arquitectura multiagente

```
Orchestrator
  ├── CollectorAgent   → extrae IoCs, consulta VirusTotal / AbuseIPDB / OTX
  ├── AnalystAgent     → clasifica (LLM o reglas), mapea MITRE ATT&CK
  ├── PrioritizerAgent → calcula riesgo, confianza y prioridad
  └── MitigationAdvisor→ genera recomendaciones (solo asesoramiento)
```

**Stack:**
- Backend: FastAPI + uvicorn, Python 3.11+
- Base de datos: SQLite (tablas: `alerts`, `iocs`, `agent_executions`, `recommendations`, `import_batches`, `users`, `user_sessions`, `human_decisions`)
- Frontend: Vanilla JS ES Modules (sin build step)
- Dependencias: `fastapi`, `uvicorn[standard]`, `httpx`, `python-dotenv`, `python-multipart`, `pydantic`, `pytest`

---

## Requisitos

- Python 3.11 o superior
- No se requiere ninguna biblioteca externa para PDF (generador implementado en Python puro)
- No se requiere ninguna biblioteca JWT externa (HS256 implementado en Python puro con `hmac` + `hashlib`)

---

## Instalación

1. Clonar el repositorio:
   ```bash
   git clone <URL_DEL_REPO>
   cd soc-agent
   ```
2. Crear el entorno virtual:
   ```bash
   python -m venv .venv
   ```
3. Activar el entorno virtual:
   ```bash
   .venv\Scripts\activate        # Windows
   # source .venv/bin/activate   # Linux / macOS
   ```
4. Instalar `requirements.txt`:
   ```bash
   pip install -r requirements.txt
   ```
5. Crear el archivo `.env` a partir de `.env.example`:
   ```bash
   cp .env.example .env
   ```
6. Inicializar la base de datos (se ejecuta automáticamente al crear el administrador o iniciar FastAPI):
   ```bash
   python -c "from backend.models.database import init_db; init_db()"
   ```
7. Ejecutar el comando para crear el administrador de demostración:
   ```bash
   python -m backend.scripts.create_admin
   ```
8. Iniciar FastAPI:
   ```bash
   uvicorn backend.api.main:app --reload
   ```
9. Ingresar en `http://127.0.0.1:8000` con las credenciales de demostración.

### Credenciales de demostración

| Campo | Valor |
|---|---|
| URL | http://127.0.0.1:8000 |
| Usuario | admin |
| Contraseña | SocAgent-Demo-2026! |
| Rol | Administrador |

> **Importante:** Las credenciales de demostración son **únicamente para desarrollo y demostraciones locales**. En producción (`APP_ENV=production`) están deshabilitadas; debes crear tus propias credenciales y configurar un `JWT_SECRET_KEY` seguro (mínimo 32 caracteres).

### Creación de usuarios analistas

Una vez autenticado como administrador, puedes crear usuarios con rol **Analista SOC** o **Administrador** desde la sección **Usuarios** de la interfaz web, o activar/desactivar cuentas existentes.

---

## API Keys necesarias

Todas las integraciones externas son **opcionales**. Sin ellas, el sistema usa modos de simulación determinista y el AnalystAgent utiliza reglas estáticas en lugar de IA.

### VirusTotal

| Parámetro | Valor |
|---|---|
| Variable | `VIRUSTOTAL_API_KEY` |
| Obligatorio | No (modo simulado si no se configura) |
| Registro gratuito | <https://www.virustotal.com/gui/join-us> |
| Límite free tier | 500 solicitudes/día, 4 req/min |

### AbuseIPDB

| Parámetro | Valor |
|---|---|
| Variable | `ABUSEIPDB_API_KEY` |
| Obligatorio | No (modo simulado si no se configura) |
| Registro gratuito | <https://www.abuseipdb.com/register> |
| Límite free tier | 1 000 solicitudes/día |

### AlienVault OTX

| Parámetro | Valor |
|---|---|
| Variable | `ALIENVAULT_OTX_API_KEY` |
| Obligatorio | No (modo simulado si no se configura) |
| Registro gratuito | <https://otx.alienvault.com> |
| Límite free tier | Según cuota de la cuenta/API de OTX |

### JWT (firma interna de tokens)

| Parámetro | Valor |
|---|---|
| Variable | `JWT_SECRET_KEY` |
| Obligatorio | Recomendado en producción |
| Generación | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| Nota | Si se omite se genera una clave efímera — las sesiones no sobreviven reinicios |

### LLM (análisis contextual con IA)

| Parámetro | Valor |
|---|---|
| Variable | `LLM_API_KEY` |
| Obligatorio | No (fallback a reglas estáticas) |
| Proveedor OpenAI | <https://platform.openai.com/api-keys> |
| Proveedor Gemini | <https://aistudio.google.com/app/apikey> |

Configuración adicional del LLM:

```env
LLM_PROVIDER=openai          # openai | gemini
LLM_MODEL=gpt-4o-mini        # o gemini-2.0-flash
LLM_API_KEY=sk-...
LLM_BASE_URL=                # Dejar vacío para usar el endpoint oficial
LLM_TIMEOUT_SECONDS=12
```

Para verificar que el AnalystAgent realmente usa el LLM, el campo `analysis_method` en la respuesta del agente indicará `llm`, `rules` o `fallback`.

---

## Variables de entorno completas

Copiar `.env.example` como `.env` y completar los valores:

```env
# Entorno: development | production
APP_ENV=development

# Orígenes CORS permitidos (separados por coma)
# En development se añade automáticamente http://localhost:* y http://127.0.0.1:*
CORS_ORIGINS=http://localhost:8000

# Base de datos
DATABASE_PATH=database/soc_agent.db

# JWT
JWT_SECRET_KEY=           # Generar con: python -c "import secrets; print(secrets.token_urlsafe(48))"
ACCESS_TOKEN_EXPIRE_MINUTES=480

# Importación de archivos
MAX_IMPORT_FILE_SIZE_MB=5

# APIs externas (todas opcionales)
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
ALIENVAULT_OTX_API_KEY=

# LLM (opcional)
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o-mini
LLM_API_KEY=
LLM_BASE_URL=
LLM_TIMEOUT_SECONDS=12
```

---

## Iniciar el servidor

```bash
# Desarrollo (con recarga automática)
uvicorn backend.api.main:app --reload

# Producción (ajustar workers según CPU)
uvicorn backend.api.main:app --host 0.0.0.0 --port 8000 --workers 2
```

---

## Gestión de usuarios

```bash
# Crear primer administrador
python -m backend.scripts.create_admin --username admin

# El administrador puede crear analistas desde la interfaz web
# Ruta: Menú → Gestión de Usuarios (solo visible para rol admin)
```

---

## Importación de alertas

Formatos soportados: **JSON** y **CSV**

- Tamaño máximo configurable con `MAX_IMPORT_FILE_SIZE_MB` (por defecto 5 MB)
- Se valida la extensión y el contenido real del archivo
- Se rechazan nombres de archivo con rutas o caracteres peligrosos
- Los errores se registran en `import_batches` sin almacenar contenido sensible

---

## Reportes descargables (RF-10)

Desde el detalle de una alerta:
- Botón **Descargar PDF** → `GET /api/alerts/{id}/report?format=pdf`
- Botón **Descargar HTML** → `GET /api/alerts/{id}/report?format=html`

Los reportes incluyen: identificación, IoCs, resultados de enriquecimiento, análisis LLM/reglas, mapeo MITRE ATT&CK, recomendaciones y decisiones humanas registradas.

---

## Aprobación humana de mitigaciones (RF-09)

Cada recomendación generada por MitigationAdvisor puede ser **aprobada** o **rechazada** por el analista autenticado.

- Las decisiones se registran en la tabla `human_decisions` (alerta, recomendación, decisión, usuario, comentarios, fecha)
- Historial consultable en `GET /api/history`
- Aprobar una recomendación **no ejecuta ninguna acción real** sobre sistemas externos

---

## Pruebas

```bash
python -m pytest -v --timeout=30
```

Cobertura de tests:
- Endpoints públicos y bloqueo de no autenticados
- RBAC: admin crea analista, analista no puede crear usuarios
- Logout e invalidación de token
- Importación multiagente y triage
- CORS en modo development y production
- Controles de seguridad en importación (tamaño, extensión, contenido malformado)
- Aprobación y rechazo de decisiones humanas + historial
- Generación de reportes HTML y PDF
- AnalystAgent: análisis con LLM y fallback a reglas

---

## Notas de seguridad

- El sistema funciona **exclusivamente como herramienta de asesoramiento**
- Ningún agente ejecuta comandos sobre firewalls, cuentas, redes ni sistemas externos
- Las API Keys nunca se almacenan en base de datos ni aparecen en logs
- En modo `production`, `allow_origins=["*"]` está desactivado; se requiere configurar `CORS_ORIGINS`
- Las contraseñas se almacenan con scrypt (factor de trabajo alto)
- Los tokens JWT expiran y las sesiones se invalidan en logout

---

## Estructura del proyecto

```
soc-agent/
├── backend/
│   ├── agents/
│   │   ├── analyst.py          # LLM + fallback a reglas
│   │   ├── collector.py        # IoC, VT/AbuseIPDB/OTX y CVE/EPSS
│   │   ├── mitigation_advisor.py
│   │   ├── orchestrator.py     # Coordina los 5 agentes y trazabilidad
│   │   └── prioritizer.py
│   ├── api/
│   │   ├── main.py             # FastAPI app, CORS y seguridad
│   │   └── routes.py           # Endpoints REST
│   ├── models/
│   │   ├── database.py         # SQLite, tablas, migraciones
│   │   └── schemas.py          # Pydantic schemas
│   ├── scripts/
│   │   ├── create_admin.py     # CLI para crear primer admin
│   │   └── evaluate_pipeline.py # Evaluación de tiempo/calidad
│   └── services/
│       ├── audit.py            # Registro de auditoría
│       ├── auth.py             # JWT HS256, scrypt, sesiones
│       ├── evaluation.py       # Métricas de evaluación del pipeline
│       ├── fp_assessment.py    # Evaluación de falsos positivos
│       ├── http_utils.py       # Cliente HTTP, caché, modo offline
│       ├── importer.py         # Importación segura JSON/CSV
│       ├── llm_client.py       # Cliente OpenAI / Gemini
│       ├── mitre.py            # Normalización MITRE ATT&CK
│       ├── report_generator.py # PDF y HTML puros
│       └── vuln_intel.py       # CVE, EPSS, CVSS y CISA KEV
├── frontend/
│   ├── app.js
│   ├── components/
│   │   ├── alertDetailPanel.js
│   │   ├── badges.js
│   │   ├── charts.js
│   │   └── i18n.js             # Traducción/escape de datos dinámicos
│   ├── layouts/
│   │   ├── sidebar.js
│   │   └── topbar.js
│   └── pages/
│       ├── alerts.js
│       ├── approvals.js        # Cola de aprobación humana
│       ├── dashboard.js
│       ├── history.js
│       ├── import.js
│       ├── login.js
│       └── users.js
├── tests/
│   ├── data/
│   ├── test_analysis_quality.py
│   ├── test_integration_pipeline.py
│   ├── test_security_and_approvals.py
│   ├── test_soc_agent.py
│   └── test_threat_intel.py
├── database/
│   └── soc_agent.db
├── .env.example
├── requirements.txt
└── README.md
```
