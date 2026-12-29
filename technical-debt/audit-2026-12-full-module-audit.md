# APILeaks — Auditoría integral módulo por módulo (2026-12-26)

**Alcance:** todo el código de producción (`apileaks.py`, `cli/`, `core/`, `modules/`, `utils/`, `mcp_server/`), ~72k LOC.
**Ejes auditados:** buenas prácticas de programación · arquitectura · mantenibilidad · clean code · errores · bugs · duplicidad.
**Método:** métricas estáticas (LOC, longitud de funciones, conteo de `except`, `type: ignore`, duplicados) + análisis cualitativo por grupos de módulos con evidencia `archivo:línea`. Los hallazgos marcados ✔verificado fueron confirmados leyendo el código directamente.

> **Documento único de deuda técnica.** Consolida y reemplaza las auditorías previas (code-quality-audit v0.3.0, refactor-plan, v1.0.0-gap-analysis, packaging-readiness y accepted-cves), ahora recogidas en los apéndices. Es el estado **actual** tras MCP, cloud, JWT v1.1.0 y el rebranding, y el backlog vigente a trabajar.

---

## Veredicto

La herramienta **funciona y está bien probada** (3785 tests, gates ruff/mypy verdes) y tiene cimientos buenos: un `OWASPModule` base, un `HTTPRequestEngine` sólido, `shared_options`/`parsers`/`config_builders` bien pensados, verificación JWT criptográficamente correcta (constant-time, rechazo de Psychic Signature), y un pipeline MCP con el patrón de errores correcto. **No hay deuda que impida operar.**

Pero hay deuda **estructural** acumulada que encarece cada cambio y esconde fallos:
- **6 god-objects/archivos** de 1.6k–4.3k LOC que mezclan HTTP + análisis + reporte.
- **~380 `except Exception`** como estrategia de error por defecto; varios **ocultan bugs reales** (hay casos documentados en el propio código).
- **Explosión de parámetros** (comandos de 80 args reenviados a mano por 3 capas).
- **Duplicación sistemática** (resolución multi-target ×4, scaffolding cloud ×3, stack HTTP ×6, bloque de registro ×12, `module_options` ×15).
- **Inversión de capas** (`mcp_server → cli`) y un **import circular** `utils ↔ core` tapado con `Any`.
- Bugs concretos de **seguridad** (inyección HTML/XSS en el reporte; tokens de confirmación MCP reproducibles) y de **corrida** (fallos de init de módulos tragados → scan "exitoso" con cobertura parcial).

**Prioridad recomendada:** primero los **P0 de seguridad/corrección** (baratos y de alto impacto), luego atacar el **`except Exception`** y la **explosión de parámetros/duplicación** (los dos que más frenan el desarrollo), y dejar la descomposición de los god-objects como trabajo incremental continuo.

---

## Métricas

| Métrica | Valor |
|---|---|
| LOC de producción | ~72.9k (`modules` 29.3k · `utils` 19.4k · `cli` 13.8k · `core` 5.3k · `mcp_server` 4.8k) |
| Archivos > 1.5k LOC | 10 (máx: `auth_testing.py` 4336) |
| Funciones > 120 líneas | 75 (máx: `par` 477, `generate_html_report` 468) |
| `except Exception` (amplio) | ~380 |
| `except:` desnudo / `except: pass` | 0 (bien) |
| `# type: ignore` | ~60 (mayoría documentados "audit #16", justificados) |
| `TODO/FIXME/XXX/HACK` | 0 (bien) |
| `print(` en vez de logger/echo | 2 |

---

## Temas transversales (los grandes aceleradores de deuda)

### T1 — `except Exception` como estrategia de error por defecto (⚠️ oculta bugs)
~380 ocurrencias. El problema **no es silencio total** (no hay `except: pass`), sino **amplitud + nivel bajo**: la mayoría hace `log.debug(...); continue`, de modo que un `AttributeError`/`KeyError`/`TypeError` por un bug propio es indistinguible de un fallo de red esperado → **falsos negativos silenciosos** (un probe que nunca corrió cuenta como "sin hallazgo"). Hotspots: `auth_testing` 34, `fuzzing/orchestrator` 26, `jwt_utils` 24, `jwt_cmds` 22, `bola_testing` 21, `jwt_attack_engine` 20, `cloud/aws` 12, `core/orchestrator` 11, `cloud/azure` 11, `engine` 10. El propio código documenta casos donde un `AttributeError` (`waf_info.name`) "fue tragado por el `except Exception` de abajo y el hallazgo nunca se reportó". **Acción:** estrechar a las excepciones esperadas (`httpx.*`, `ValueError`, `json.JSONDecodeError`) y dejar propagar las inesperadas.

### T2 — God-objects / archivos gigantes (mantenibilidad)
`auth_testing.py` (4336, ~70 métodos), `discovery_cmds.py` (3832), `bola_testing.py` (3672, ~75 métodos), `modules/fuzzing/orchestrator.py` (3347, 3 god-classes en un archivo), `core/config.py` (1958, ~35 dataclasses + loader), `core/engine.py` (1591, `APILeakCore` ~1380 LOC). Cada uno mezcla responsabilidades (HTTP + payloads + análisis + severidad + construcción de findings). **Acción:** descomposición incremental por responsabilidad; empezar por extraer helpers compartidos (ver T4).

### T3 — Explosión de parámetros y reenvío a mano (mantenibilidad, fuente de bugs)
`dir` (~80 params), `_run_dir_core` (~75), `par` (46), `create_enhanced_config` (26), `request_cmd` (23). Cada opción se cablea en 3–5 sitios; `create_default_config` reenvía 26 args **posicionalmente** a `create_enhanced_config` (insertar un parámetro en medio desalinea todo en silencio). **Acción:** agrupar opciones en dataclasses/`@dataclass` de contexto y adoptar los decoradores de `shared_options` (que ya existen pero `dir`/`par` no usan).

### T4 — Duplicación sistemática
- Resolución `--target/--target-file/--max-hosts` duplicada **×4** (`dir`, brute-spec, `par`, `scan`). ✔verificado
- Scaffolding cloud (`_handle_*_error`, `_call_with_backoff`) **×3** (aws/gcp/azure) que debería vivir en `base.py`.
- Stack `RateLimiter+RetryConfig+HTTPRequestEngine` reconstruido **×6** en `core/orchestrator` con números mágicos copiados (`max_attempts=3, backoff_factor=2.0`).
- Bloque `if "x" not in modules: register(...)` **×12** en `engine._initialize_owasp_modules`.
- Patrón decorador+aplicador **×15** en `cli/module_options.py` (1566 LOC casi todo mecánico).
- Construcción inline de `Finding(id="", scan_id="", ...)` **~56 veces** en los módulos OWASP.
- Parseo de JWT (`token.split(".")`) repetido **×7** en `jwt_utils`.
- **Doble `_par_kwargs = {...}`** idéntico en `discovery_cmds.py:3179` y `:3222` (el primero es código muerto). ✔verificado
- **Dos clientes HTTP**: `http_client.py` (el bueno) y `jwt_attack_http_client.py` (443 LOC, autodescrito como fallback no usado). ✔verificado

### T5 — Arquitectura / capas
- **Inversión de capas:** `mcp_server/scan_handler.py` importa de `cli/` (`cli.config_builders`, `cli.owasp_descriptors`). El flujo debería ser `mcp_server → core`, no `→ cli`. La lógica de construcción de config que comparten CLI y MCP debe bajar a `core` (o una capa común).
- **Import circular `utils ↔ core`:** `utils/findings.py` importa de `core` y `core` importa de `utils.findings`; se tapa con `Any` y imports locales diferidos. `findings.py` es en realidad un **modelo de dominio de `core`** mal ubicado en `utils`. ✔verificado (ya lo vimos esta sesión)
- **Tres "orchestrators" con el mismo nombre** y responsabilidades distintas: `core/orchestrator.EnhancedOrchestrator`, `modules/fuzzing/orchestrator.FuzzingOrchestrator` (fachada que delega a 3 god-classes), `modules/cloud/orchestrator.CloudAuditOrchestrator`. Además `core/engine` también orquesta fases y se solapa con `EnhancedOrchestrator`.
- **God-config sin validación real:** `core/config.py` dice "Pydantic validation" en el docstring pero son dataclasses planas con `**kwargs`; un typo en el YAML lanza un `TypeError` opaco envuelto como `ValueError`. ✔verificado (no hay pydantic)

---

## Backlog priorizado

> **Avance (2026-12-28):** ✅ **A01–A07** (todos los P0), **B04, B06, B08, B09, B10, C03** hechos y verificados (suite 3785 passed, ruff/mypy verdes). Bonus: al arreglar A06 se corrigió un bug latente en `modules/cloud/normalizer.py` (la redacción podía borrar el `account_context`, rompiendo un property test de forma intermitente en CI). ✅ **B02** (backpressure del fuzzer). ✅ **B01** (4 partes): todos los handlers `except Exception` de nivel **error/warning** que "loguean y continúan" (orchestrator, engine, fuzzer, los 12 módulos OWASP, cloud, advanced, core, utils, mcp — ~65 sitios) ahora loguean `error_type` + `exc_info=True`, así un bug real aparece como traceback completo en vez de una línea indistinguible de un fallo de red. **Retenidos a propósito** (son correctos): los catches `debug` por-probe (un probe que falla no debe abortar el módulo), el patrón de verificadores `except -> return False/inválido` en `jwt_utils`, y los catches con `# noqa`/`# defensive` justificados. ✅ **B05** (base cloud: `_handle_cloud_error` + `_call_with_backoff` compartidos en `base.py`; cada provider implementa solo `_classify_error`/`_error_log_context`; eliminadas 2 rutas sync muertas de AWS).
>
>✅ **B07** (factory `_new_finding` + `_parse_json_body` compartidos en `OWASPModule`; las 68 construcciones inline de `Finding` en los 12 módulos ruteadas por la factory y eliminadas 67 líneas `scan_id=""`; `business_flows` ya hereda `_parse_json_body`). Pendiente menor/opcional: migrar los 9 `json.loads(response.text)` inline a `_parse_json_body` (cada uno envuelve su propio control de flujo).
>
>✅ **P3 (D02–D08)**: **D02** docstring stream-of-conciencia de `_run_ai_triage_section` reescrito; **D03** params no-Optional con default None corregidos (`Finding.headers`/`timestamp` → `field(default_factory=...)`, `save_reports(output_filename)` → `str | None`); **D04** constantes mágicas nombradas (`CLOUD_METADATA_TARGETS` hoisted a módulo en ssrf, `_SIGNIFICANT_BODY_DIFF_BYTES`, `DEFAULT_CONCURRENCY`); **D05** `secret_scanner` (dedup de matches solapados + `redact` ya no revela 8/9 chars en secretos cortos); **D06** mapeo de excepciones SDK compartido (`translate_sdk_errors`) entre OpenAI/Anthropic (Bedrock usa códigos botocore, se deja); **D08** `import_sources` (headers duplicados combinados RFC 7230, detección de URL recursiva en bodies anidados). **D07 NO hecho a propósito**: cachear `manifest_hash` debilitaría una función de detección de tampering (`MCPToolSpec` es mutable) a cambio de un micro-ahorro — mala relación seguridad/beneficio. D01 ya estaba ✔.
>
>✅ **C05** (`core/config.py` 2012→716 líneas; dataclasses partidas por dominio en `config_base`/`config_fuzzing`/`config_owasp`/`config_auth`/`config_runtime`/`config_cloud`; `config.py` queda como agregador —`APILeakConfig`+`ConfigurationManager`— y re-exporta todo con `__all__`, así los ~176 callers `from core.config import X` no cambian. Dependencias base←dominios←config.py sin ciclo; `from __future__ import annotations` en cada módulo —seguro: nada resuelve anotaciones en runtime—. ruff+mypy 117 archivos, suite 3785).
>
>✅ **C04** (registro de módulos OWASP table-driven: los 12 bloques `if ... register` → una tabla `(engine_key, clase, config_field)` + loop; reconcilia los 2 identificadores que divergen por módulo; loop de `safe_mode` intacto para no cambiar comportamiento). ✅ **C06** (renombrados los orchestrators y resuelta la colisión real: **dos** clases se llamaban `CloudAuditOrchestrator`. `core/cloud_audit.py`→`CloudAuditRunner`, `modules/cloud/orchestrator.py`→`CloudGatewayAuditCoordinator`, `core/orchestrator.py::EnhancedOrchestrator`→`ScanOrchestrator`; `FuzzingOrchestrator` sin cambios. Validado en vivo contra el lab: imports resuelven, colisión eliminada, jwt login OK). ✅ **C07** (reporte HTML con plantilla Jinja2 autoescape `templates/report.html`; el f-string de ~470 líneas + 3 helpers `_generate_*_html` → contexto estructurado + plantilla. **Autoescape es el fix de raíz de A01/XSS**: todo valor influido por el objetivo se escapa solo; verificado que un `<script>` inyectado sale como `&lt;script&gt;`. Chart data con `|tojson` en vez de repr de `list()`).
>
>✅ **C01** (`Finding`/`FindingsCollector`/`FindingClassificationError` movidos a `core/findings.py` vía `git mv`; los 3 importadores de `core` repunteados; `utils/findings.py` queda como shim de re-export —incl. `Severity`, que varios `modules.advanced.*` importan por ahí— → ciclo `utils↔core` roto). ✅ **C02** (`config_builders` bajado a `core/config_builders.py`; los 3 módulos MCP repunteados; `cli/config_builders.py` queda como shim → inversión `mcp_server→cli` de config eliminada. **No movidos a propósito**: `cli.owasp_descriptors`/`cli.parsers` que MCP aún importa — son genuinamente capa CLI (dependen de `cli.module_options`/`click`); bajarlos a `core` crearía una inversión peor `core→cli`/`core→click`).
>
>✅ **B03** (reenvío por keyword). El riesgo real era el reenvío **posicional**: `create_default_config`→`create_enhanced_config` (25 args, incl. `False,"critical",False,None,None` sueltos) y dos callers largos (`scan_cmds.py:477` 10 args, `discovery_cmds.py:2348` 12 args) — todos convertidos a keyword, así insertar un parámetro a mitad de la firma ya no desalinea silenciosamente el resto. **Descartado a propósito**: el rewrite a context-dataclass de los ~80 params de `dir`/`par`/`_run_dir_core`, porque esos **ya reenvían por keyword** (`target=target, wordlist=wordlist, …`) → no hay hazard de desalineación; sería churn cosmético con alto riesgo de regresión y cero ganancia de seguridad/función.
>
> 🔖 **RETOMAR AQUÍ → casi todo cerrado.** Hecho: P0 (A01–A07), P1 (B01–B10), P2 (C01–C07), P3 (D01–D06, D08). **Diferido a propósito**: **C08** (partir god-objects auth/bola/fuzzing — L/incremental, alto riesgo, solo mantenibilidad) y **D07** (cachear `manifest_hash`, debilita tamper-detection). **Último pendiente operativo**: reactivar GitHub Actions (`enabled=true`) + push final para confirmar CI cuando se decida cerrar del todo. Módulo por módulo, 1 commit por archivo.
>
> ⚠️ **GitHub Actions siguen DESACTIVADAS** (`repos/MoisesTapia/apileaks/actions/permissions` → `enabled=false`). **No reactivar** hasta cerrar todo el refactor (quedan P2/P3 opcionales); al terminar: `gh api --method PUT /repos/MoisesTapia/apileaks/actions/permissions -F enabled=true` y un push final para confirmar CI.
>
> ⚠️ **GitHub Actions desactivadas temporalmente** (`repos/.../actions/permissions enabled=false`) durante el refactor para no gastar minutos. **Reactivar al terminar** (`enabled=true`).

Prioridad: **P0** = seguridad/corrección (hacer ya) · **P1** = alto impacto en velocidad de desarrollo · **P2** = mantenibilidad · **P3** = pulido. Esfuerzo: S (<½ día) · M (1–2 días) · L (>2 días, incremental).

### P0 — Seguridad y corrección (bajo esfuerzo, alto impacto)

| ID | Hallazgo | Tipo | Archivos | Esf. |
|----|----------|------|----------|------|
| **A01** | **Inyección HTML / XSS almacenado en el reporte HTML.** Datos de findings influidos por el objetivo (`evidence`, `endpoint`, `target_url`, `payload`) se interpolan sin escapar en `<td>` y en atributos `title="{finding.evidence}"`. Un objetivo malicioso inyecta markup/script que ejecuta al abrir el reporte. 0 usos de `html.escape`. ✔ | Bug/Seguridad | `utils/report_generator.py` (`_generate_findings_table_html` ~963, `_generate_endpoints_table_html` ~1035, `_generate_executive_summary_html`, header ~785) | M |
| **A02** | **Tokens de confirmación MCP reproducibles.** `DestructiveConfirmationGate.check` no valida expiración/nonce ni liga el token al `caller_identity`; un token capturado se reusa indefinidamente para esa tool. | Bug/Seguridad | `mcp_server/confirmation_gate.py` (~108) | S |
| **A03** | **Rate-limiter MCP con fuga de memoria.** `_buckets`/`_locks` crecen 1 entrada por `client_id` para siempre (clave = IP en HTTP) → DoS en server de larga vida. Falta poda de buckets vacíos. | Bug | `mcp_server/rate_limiter.py` | S |
| **A04** | **Fallos de init de módulos tragados → scan "exitoso" con cobertura parcial.** `_initialize_owasp_modules` termina en `except Exception: log.error(...)`; si falla construir un módulo, el scan sigue y reporta éxito sin ese módulo. | Bug | `core/engine.py` (~935, fin del método) | S |
| **A05** | **Swallows totalmente silenciosos** (sin log) que ocultan errores: `_scalar_value_equal` (`except: return False`) y lookup de spec (`except: write_operation=None`). ✔ | Bug | `modules/owasp/bola_testing.py:1803, 1949` | S |
| **A06** | **Clasificación de error cloud por substring frágil.** GCP/Azure deciden permiso/throttle con `"403" in str(exc).lower()` etc.; cualquier mensaje con "403"/"429" se misclasifica y desvía retry/skip. AWS lo hace bien (`exc.response["Error"]["Code"]`). | Bug | `modules/cloud/gcp_api_gateway.py` (~614), `azure_apim.py` (~730) | M |
| **A07** | **`config` sin validación real + error opaco.** `**kwargs` unpack → `TypeError` por typo en YAML envuelto como `ValueError("Configuration validation failed")`; valida existencia de wordlists aunque la fase esté desactivada. Docstring miente ("Pydantic"). | Bug/Buenas prácticas | `core/config.py` (`_dict_to_config` ~1557, `validate_configuration` ~1877) | M |

### P1 — Aceleradores de desarrollo (error-handling, params, duplicación)

| ID | Hallazgo | Tipo | Archivos | Esf. |
|----|----------|------|----------|------|
| **B01** | **Estrechar `except Exception`** (T1). Reemplazar los log-and-continue por excepciones esperadas; dejar propagar las inesperadas. Priorizar hotspots. | Buenas prácticas/Bug | `auth_testing`, `fuzzing/orchestrator`, `bola_testing`, `core/orchestrator`, `engine`, cloud | L |
| **B02** | **Backpressure en fuzzing.** `_execute_batch` crea una task por request de TODO el presupuesto y hace un `asyncio.gather` único; el semáforo solo limita HTTP en vuelo, no los objetos coroutine. Memoria/scheduling para wordlists grandes. Introducir productor/consumidor por chunks. | Bug/Rendimiento | `modules/fuzzing/orchestrator.py` (~808, `_fuzz_wordlist` ~618) | M |
| **B03** | **Agrupar parámetros (T3).** Context dataclasses para `dir`/`par`/`scan`/`request`; eliminar reenvío posicional de `create_default_config`→`create_enhanced_config`. | Arquitectura/Mantenibilidad | `cli/commands/discovery_cmds.py`, `cli/config_builders.py`, `cli/commands/scan_cmds.py` | L |
| **B04** | **Helper único de resolución multi-target** (elimina duplicación ×4). | Duplicidad | `cli/parsers.py` (nuevo) + `dir`/`par`/`scan` | S |
| **B05** | **Base cloud compartida** `_handle_error`/`_call_with_backoff` en `modules/cloud/base.py` (elimina ×3) + eliminar rutas sync/async duplicadas en AWS. | Duplicidad | `modules/cloud/*` | M |
| **B06** | **Helper de stack HTTP** en `core/orchestrator` (elimina ×6 + números mágicos). | Duplicidad | `core/orchestrator.py` | S |
| **B07** | **Factory de finding + helpers compartidos** (`_parse_json_body`, comparación baseline) en `OWASPModule` base; eliminar `Finding(id="",scan_id="",...)` inline ~56×. | Duplicidad/Arquitectura | `modules/owasp/registry.py` + todos los módulos | L |
| **B08** | **Eliminar cliente HTTP muerto** `jwt_attack_http_client.py` (443 LOC, no usado) o fusionarlo con `HTTPRequestEngine`. ✔ | Duplicidad/Dead code | `utils/jwt_attack_http_client.py` | S |
| **B09** | **Borrar `_par_kwargs` duplicado** (código muerto). ✔ | Duplicidad/Dead code | `cli/commands/discovery_cmds.py:3179` | S |
| **B10** | **`except: continue` silencioso en brute-secret** misclasifica un verificador roto como "secreto no encontrado". | Bug | `cli/commands/jwt_cmds.py:1011` | S |

### P2 — Mantenibilidad / arquitectura

| ID | Hallazgo | Tipo | Archivos | Esf. |
|----|----------|------|----------|------|
| **C01** | **Mover `Finding`/`FindingsCollector` a `core`** para romper el ciclo `utils ↔ core` y quitar los `Any`/imports diferidos. | Arquitectura | `utils/findings.py` → `core/` | M |
| **C02** | **Bajar la construcción de config a `core`** para arreglar la inversión `mcp_server → cli`. | Arquitectura | `mcp_server/scan_handler.py`, `cli/config_builders.py` | M |
| **C03** | **Factory de opciones** `_make_options_decorator(LIST)` (elimina ~15 copias). | Duplicidad | `cli/module_options.py` | S |
| **C04** | **Registro de módulos table-driven** (elimina bloque ×12 + reconcilia los 3 esquemas de nombres). | Duplicidad/Bug | `core/engine.py` (~935) | M |
| **C05** | **Partir `core/config.py`** por dominio (fuzzing/owasp/cloud/auth/reporting). | Mantenibilidad | `core/config.py` | L |
| **C06** | **Renombrar los 3 "orchestrators"** y aclarar engine vs EnhancedOrchestrator. | Clean code/Arquitectura | `core/`, `modules/fuzzing`, `modules/cloud` | M |
| **C07** | **Template engine (Jinja2 autoescape)** para el reporte HTML (resuelve A01 de raíz y el método de 468 líneas). | Mantenibilidad | `utils/report_generator.py` | M |
| **C08** | **Partir los god-objects** (auth/bola/fuzzing) en sub-módulos por tipo de ataque. Incremental. | Mantenibilidad | `modules/owasp/*`, `modules/fuzzing/*` | L |

### P3 — Pulido / clean code

| ID | Hallazgo | Tipo | Archivos | Esf. |
|----|----------|------|----------|------|
| **D01** | Round-trip inútil `json.dumps(...)`→`json.loads(...)` + `end_time` muerto + timing duplicado ×5 + 3xx-como-éxito. ✔ | Bug menor/Clean code | `modules/owasp/resource_consumption.py:443/457/463` | S |
| **D02** | Docstring auto-contradictorio (flujo de conciencia) en `_run_ai_triage_section`. | Clean code | `cli/runner.py` (~115) | S |
| **D03** | Anotaciones `= None` en parámetros no-`Optional` (findings, jwt_attack_http_client, report_generator `output_filename`). | Buenas prácticas | varios | S |
| **D04** | Constantes mágicas inline: `CLOUD_METADATA_TARGETS` duplicada en 2 métodos SSRF; umbral `> 20`; `depth > 6`; `concurrency or 50`. | Clean code | `ssrf_testing`, `cli/output`, `fuzzing/orchestrator` | S |
| **D05** | `secret_scanner`: sin dedup de matches solapados (un token matchea 3 patrones → 3 findings); `redact()` revela 8/9 chars en secretos cortos. | Bug menor | `utils/secret_scanner.py` | S |
| **D06** | Providers AI (`openai`/`anthropic`/`bedrock`) casi idénticos; colapsar el mapeo de excepciones del SDK. | Duplicidad | `utils/ai/*` | S |
| **D07** | `manifest_hash()` se recomputa (SHA-256 de todo el manifiesto) en cada invocación MCP; cachear. | Rendimiento | `mcp_server/tool_registry.py` (~330) | S |
| **D08** | `import_sources`: headers en latin-1 vs body utf-8; headers duplicados colapsados; detección de URL solo en claves top-level. | Bug menor | `utils/import_sources.py` | S |

---

## Detalle módulo por módulo

Cada entrada lista hallazgos con `archivo:línea` y el ID de backlog asociado.

### `modules/owasp/` (29.3k LOC — el grueso)

| Archivo | LOC | Hallazgos | Backlog |
|---|---|---|---|
| `auth_testing.py` | 4336 | God-object (~70 métodos: JWT, OAuth, OTP brute, timing oracle, password spraying, rate-limit bypass en una clase). 34 `except Exception`. 28 `Finding(id="",...)` inline. `JWTToken.vulnerabilities: list = None` (usar `field(default_factory=list)`, :48). Reusa BOLA vía `__new__` para predictibilidad (:2609) — acoplamiento. | B01, B07, C08, D03 |
| `bola_testing.py` | 3672 | God-object (~75 métodos). 21 `except`; **2 swallows silenciosos** (:1803, :1949). `_responses_indicate_same_object` (:1364) duplica lógica de `utils/authz_baseline`. `_shannon_entropy`/predictabilidad usados por reach-in desde auth. | A05, B01, B07, C08 |
| `ssrf_testing.py` | 1838 | Funciones enormes: `_test_body_injection` (:557, ~231 líneas, 4-5 niveles de anidación), `_test_imported_request` (:1375, ~191), `_test_endpoint` (:386, ~157). `CLOUD_METADATA_TARGETS` constante local duplicada en 2 métodos (:414, ~693). Override de severidad copy-pasteado. | B01, C08, D04 |
| `resource_consumption.py` | 965 | Round-trip `json.dumps→json.loads` (:443/457). `end_time` muerto + timing duplicado ×5 (:463,651,787,925). `success = 200<=code<400` trata 3xx como "procesó el payload" → falsos positivos (:466). 11 `except`. | D01, B01 |
| `property_level_auth.py` | 1521 | 10 `except` debug-and-continue. Parseo JSON inline (:455,950,1054,1293,1388). | B01, B07 |
| `function_level_auth.py` | 1041 | 7 `except`. (El audit previo #16 ya arregló un merge-dup aquí.) | B01 |
| `business_flows.py` | — | Ya factorizó `_parse_json_body` (:508) — **debería ser el helper compartido** de todos los módulos. | B07 (positivo) |
| `registry.py` | — | `OWASPModule(ABC)` base **anémica** (solo config+logger); no comparte HTTP/finding/parsing. MRO de mixins inconsistente entre módulos (`OWASPModule, SafeModeGuard, NegativeControlMixin` vs invertido). | B07 |
| `inventory_management.py`, `security_misconfiguration.py`, `unsafe_consumption.py`, `parameter_pollution.py`, `spec_driven_testing.py` | 300–320 c/u | Módulos pequeños y sanos; mismos patrones de `except` amplio pero menor volumen. | B01 |

### `modules/fuzzing/` y `modules/cloud/`

| Archivo | LOC | Hallazgos | Backlog |
|---|---|---|---|
| `fuzzing/orchestrator.py` | 3347 | **Mal nombrado**: `FuzzingOrchestrator` (:3131) es fachada de ~210 líneas que delega en 3 god-classes en el MISMO archivo: `EndpointFuzzer` (:212, ~1290), `ParameterFuzzer` (:1546, ~1280), `HeaderFuzzer` (:2830). Backpressure: gather-all sin chunking (:808). `asyncio.Semaphore` creado en `__init__` (:301) → riesgo de loop-binding al reusar con `asyncio.run` (MCP). 26 `except`. | B02, B01, C08 |
| `cloud/aws_api_gateway.py` | 973 | `_handle_aws_error` (:928), `_call_paginate_v1/v2` (:889/910). Rutas sync+async duplicadas (`_audit_custom_domains` :508 vs `_async` :531; usage_plans :618 vs :658). 12 `except`. | B05, B01 |
| `cloud/gcp_api_gateway.py` | — | `_handle_gcp_error` (:602) por substring en `str(exc)`. 7 `except`. | A06, B05 |
| `cloud/azure_apim.py` | — | `_handle_azure_error` (:720) por substring. `audit` (:~223 líneas). 11 `except`. | A06, B05 |
| `cloud/orchestrator.py` | — | Lee atributo privado `getattr(auditor, "_account_context", provider)` con fallback silencioso (mislabela si se renombra el campo). | B05 |
| `mcp_security/poisoning_detector.py` | — | Detección regex heurística; 0 `except`. FP/FN inherentes al enfoque, no es defecto. | — |

### `cli/` (13.8k LOC)

| Archivo | LOC | Hallazgos | Backlog |
|---|---|---|---|
| `commands/discovery_cmds.py` | 3832 | `dir` (~80 params, reenvío a mano ×2), `_run_dir_core` (~75 params), `par` (~363, con **`_par_kwargs` duplicado** :3179/3222). Resolución multi-target duplicada (×4 con `scan`). `ScanScopeError`/`select_scope_records` definidos en medio del módulo. `except ... # noqa: BLE001` (:1961, :3564). | B03, B04, B09, B01 |
| `commands/jwt_cmds.py` | 2178 | 22 `except Exception`; `except: continue` silencioso (:1011) misclasifica; genéricos "Unexpected error"+`exit(1)` borran traceback. Exit codes inconsistentes (130 solo en attack-test). `jwt_attack_test` (~366), `jwt_brute_secret` (~204). | B10, B01, C08 |
| `module_options.py` | 1566 | ~15 triples casi idénticos (lista + decorador + aplicador); loop `for option in reversed(X)` copy-pasteado. | C03 |
| `commands/scan_cmds.py` | 1067 | `_build_and_run` god-function (~397). `_apply_transversal_overrides` duplica overrides PRE y POST-load (dos fuentes de verdad). `except` top-level borra traceback (re-lanza ClickException primero, bien). | B03, B01 |
| `config_builders.py` | 534 | `create_enhanced_config` (26 params, ternarios `if advanced_config else` repetidos ×8, lista `version_patterns` duplicada). `create_default_config` reenvía **posicionalmente** 26 args. | B03 |
| `runner.py` | 731 | `run_enhanced_apileak` (~363): scan+report+echo+baseline+AI+CI gate juntos. Docstring auto-contradictorio en `_run_ai_triage_section` (~115). Secciones AI near-idénticas (`except` defendible: AI no debe tumbar el scan). | D02, C08 |
| `shared_options.py` | 589 | **La parte buena** (mecanismo de opciones compartidas), pero `dir`/`par` no lo usan; `--timeout/--retries/--max-requests/--concurrency` declarados 2 veces (en `TRANSVERSAL_OPTIONS` y en los grupos). | B03 |
| `output.py` | 183 | Limpio. Umbral mágico `> 20` (~175). | D04 |
| `parsers.py` | 459 | Correcto (hogar adecuado de parsing). `load_user_agents_from_file` broad `except`+`exit(1)` (:165). | B01 |
| `commands/request_cmd.py` | 1364 | `request_cmd` (23 params). **Positivo:** valida conflictos de body y `--plugin` sin `--parameters`. `_run_sqli_plugin`/`_run_xss_plugin` paralelos (candidato a abstracción). `except` genérico borra traceback (:1238). | B03 |

### `utils/` (19.4k LOC, 47 archivos)

| Archivo | LOC | Hallazgos | Backlog |
|---|---|---|---|
| `report_generator.py` | 1721 | **A01: inyección HTML/XSS** (0 `html.escape`; datos del objetivo en `<td>` y en atributos `title=`). `generate_html_report` (468 líneas, CSS+JS+HTML en un f-string). `generate_txt_report` (308), `save_reports` (244, mezcla selección+generación+escritura+verificación+metadata). Chart JS inyecta `list(...)` repr en vez de `json.dumps`. XML/JSON **sí** son seguros (ElementTree/json.dumps). | A01, C07 |
| `jwt_utils.py` | 1391 | 24 `except` (en verificadores "cualquier error = inválido" es defendible; los loaders de clave que hacen `continue` ocultan bugs). **Cripto correcta** (constant-time, Psychic Signature rechazada). 9 `type:ignore` justificados (audit #16). Parseo `split(".")` repetido ×7. | B01, (cripto OK) |
| `http_client.py` | 991 | El cliente **bueno**. Solo 1 `except`. `batch_request` chequea `isinstance(r, BaseException)` (bug previo ya arreglado). 2 `type:ignore` documentados. | — (referencia) |
| `jwt_attack_http_client.py` | 443 | **Dead code**: autodescrito como fallback no importado por el pipeline. Duplica retry/backoff del engine. Fuga de `AsyncClient` si no se usa con `async with`. `= None` en params no-Optional. | B08, D03 |
| `findings.py` | 953 | **Import circular `utils↔core`** (importa `core.config`/`core.logging`, lo importa `core.engine`). God-util: `SEVERITY_RULES`/`CATEGORY_TO_OWASP`/`IN_SCOPE`/`EMITTED` duplican la lista de categorías ×4 (sincronización manual). `evidence_chain: Any` para evitar ciclo. `headers/timestamp = None` no-Optional. | C01, D03 |
| `jwt_attack_engine.py` | 1752 | 20 `except`. (Motor central de ataque JWT; funcional.) | B01 |
| `secret_scanner.py` | 176 | Sin dedup de matches solapados; `redact()` revela 8/9 en secretos de 9 chars; patrones `(?i)` amplios con FP. Puro/read-only (bien). | D05 |
| `import_sources.py` | 358 | defusedxml (bien, XXE-safe). Header latin-1 vs body utf-8; headers duplicados colapsados; detección URL solo top-level. `except` skip-and-warn amplio. | D08 |
| `ai/` (provider_base + 3) | — | `provider_base` limpio (ABC + factory lazy). `openai`/`anthropic`/`bedrock` casi idénticos (mismo guard de import + mismo except-ladder). | D06 |
| `sarif_formatter.py` | — | Limpio; `report_generator` delega bien a él (patrón a replicar para otros formatos). | — (referencia) |

### `core/` (5.3k LOC)

| Archivo | LOC | Hallazgos | Backlog |
|---|---|---|---|
| `config.py` | 1958 | **God-config.** ~35 dataclasses + `ConfigurationManager` (loader+9 `_build_*`+validación+merge). **Sin validación real** (docstring "Pydantic" falso; `**kwargs` unpack; `TypeError`→`ValueError` opaco :1609). `validate_configuration` débil (:1877): valida wordlists aunque la fase esté off; no valida rate/concurrency/depth/URLs/módulos. `merge_cli_overrides` por strings mágicos. | A07, C05 |
| `engine.py` | 1591 | **God-class `APILeakCore`** (~1380 LOC, ~25 métodos). `_initialize_owasp_modules` (:935, ~226): bloque register ×12 + 3 esquemas de nombres reconciliados por comentario (trampa latente) + **traga fallos de init** (A04). `OWASPModuleRegistry` existe pero no se usa (abstracción muerta). 10 `except`. | A04, C04, C08 |
| `orchestrator.py` | 741 | `EnhancedOrchestrator`. 11 `except` que tragan fases avanzadas (comentario documenta un `AttributeError` que estuvo oculto). Stack HTTP reconstruido ×6 con números mágicos. `_get_execution_order` topo-sort O(n²) que ante ciclo "corre igual" (silencioso). | B06, B01, C06 |
| `logging.py`, `monitoring.py` | — | `monitoring` 4 `except` (mismo patrón). `logging` correcto (structlog). | B01 |

### `mcp_server/` (4.8k LOC)

| Archivo | Hallazgos | Backlog |
|---|---|---|
| `tool_registry.py` | `invoke` (~194 líneas) **bien estructurado** (rate-limit→validate→inject-flag→gate→`wait_for`→audit en `finally`; preserva/re-lanza, no traga). `manifest_hash()` recomputado en cada invocación. | D07 (positivo en lo demás) |
| `confirmation_gate.py` | **A02: tokens reproducibles** (sin expiry/nonce/binding a caller). | A02 |
| `rate_limiter.py` | Algoritmo correcto; **A03: fuga** de `_buckets`/`_locks` sin poda. | A03 |
| `scan_handler.py` | **Inversión de capas**: importa de `cli/` (`create_enhanced_config`, `all_keys`). | C02 |

---

## Plan de ataque sugerido (orden)

1. **Sprint seguridad/corrección (P0):** A01, A02, A03, A04, A05 (los 4 últimos son S; A01 es M pero crítico). Cierra los bugs de seguridad y los que falsean resultados.
2. **Sprint "quick wins" de duplicación/dead-code (P1 cortos):** B04, B06, B08, B09, B10, C03 — todos S, borran mucho ruido y reducen superficie.
3. **Sprint error-handling (P1):** B01 por hotspots (empezar `core/orchestrator`, `engine`, luego `fuzzing`, `auth`, `bola`). Añadir un lint que prohíba `except Exception` nuevo sin justificación.
4. **Sprint arquitectura (P1/P2):** B02 (backpressure), B03 (context dataclasses), B05/B07 (bases compartidas), C01/C02 (romper ciclo + inversión), C04 (registro table-driven).
5. **Continuo (P2/P3):** C05/C06/C07/C08 (descomposición god-objects, template HTML) y los D* como se vayan tocando los archivos.

**Recomendación para "empezar ya":** A04 + A05 + B09 + B10 (todos S, 1 commit cada uno, alto valor: dejan de ocultarse fallos reales y se borra código muerto), y en paralelo A01 (reporte HTML) por ser el único de seguridad con exposición directa al analista.

---

## Apéndice A — Rationale de `# type: ignore` (antes "audit #16")

Los comentarios en el código que dicen *"see technical-debt/... (Apéndice A)"* se refieren a esta
sección. Todos los `# type: ignore` del repo (~60) caen en patrones de **falso positivo verificado**
de los *stubs* de terceros, no silencian bugs reales:

1. **`[abstract]` de `cryptography`.** Los stubs de `cryptography` marcan como abstractas clases de
   hash/curva/padding que en realidad son concretas (`hashes.SHA256()`, `ec.SECP256R1()`,
   `padding.PKCS1v15()`). Instanciarlas es correcto en runtime; mypy se queja por el stub. Se
   suprime por línea con el código de error exacto.
2. **`[assignment]` por dispatch multi-algoritmo.** Una misma variable (`pad`, `public_key`,
   `key_loader`, `digestmod`) recibe tipos distintos según la rama (PSS vs PKCS1v15, RSA vs EC),
   y mypy infiere un tipo estrecho de la primera rama. Se anota o se suprime por línea.
3. **httpx `**kwargs` dinámicos** (`http_client.py`): `**client_kwargs`/`**request_kwargs` chocan
   con la firma sobrecargada de httpx → `[arg-type]` por línea, documentado.

Regla: ningún `# type: ignore` nuevo sin código de error específico y una línea de justificación.
El gate de mypy cubre el 100% del código (baseline vacío); estos ignores no lo debilitan.

## Apéndice B — CVEs aceptados (allowlist de `pip-audit`)

Vulnerabilidades que CI ignora deliberadamente, con justificación. Cada ID se pasa a
`pip-audit --ignore-vuln <ID>` en `code-quality.yml` y `dependency-scan.yml`.

> Política: solo se aceptan vulnerabilidades **sin versión parcheada disponible**, tras revisión.
> Quitar el ignore en cuanto exista fix.

**`orjson` — PYSEC-2026-4403, 4404, 4405, 4406** (aceptado 2026-12-16). Afecta a orjson 3.13.0, que
es la **última** release publicada; no hay versión a la que actualizar. orjson se usa solo para
serialización JSON de salida; APILeaks no deserializa JSON de terceros con orjson hacia los sinks
reportados. **Revisión:** cuando orjson publique un fix, subir el pin, regenerar
`requirements-mcp.txt` y quitar los cuatro `--ignore-vuln`.

## Apéndice C — Empaquetado / PyPI (deuda abierta)

**Estado:** no publicable a PyPI todavía; correr desde fuente funciona.

Ya hecho: `[tool.setuptools] py-modules = ["apileaks"]` (arregla el entry-point y el editable
install de `make setup-dev`); `[project.urls]` corregido; docs sin falsas promesas de `pip install`.

Pendiente para un PyPI funcional (ítems de backlog, prioridad P3 salvo que se decida publicar):
1. **Bundlear datos** (`wordlists/`, `config/`, `templates/`) — hoy no entran al wheel.
2. **Resolución de datos vía `importlib.resources`** — ~34 referencias en 8 archivos resuelven por
   ruta relativa al árbol fuente; una instalación no-editable no encontraría sus datos.
3. **`MANIFEST.in`** para el sdist.
4. **Infra PyPI** (Trusted Publishing + descomentar el job) cuando 1–3 estén.
5. Migrar el clasificador de licencia deprecado a expresión SPDX (`license = "MIT"`).
