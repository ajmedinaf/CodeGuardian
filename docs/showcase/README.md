# CodeGuardian Technical Showcase · dossier de entrega

Esta carpeta contiene una demostración **ejecutable y auditable**, un informe HTML
real, un escaparate web interactivo, pruebas de seguridad del flujo de parches y
material audiovisual para LinkedIn.

**Objetivo:** enseñar cómo CodeGuardian decide *qué propuestas admitir*,
no atribuir al modelo una fiabilidad que no ha sido medida.

## Entregables

| Capacidad | Evidencia o archivo | Alcance comprobado |
| --- | --- | --- |
| 1. Repositorio Java externo | [Apache Commons Compress 1.28.0](evidence/README.md), [JSON de ejecución](evidence/demo-summary.json) | Checkout original verificado por Git SHA y tag, 408 fuentes Java y 233 archivos de tests, 4/4 escenarios controlados; sin atribuir hallazgos a SonarQube |
| 2. Seguridad del parche | [9 escenarios ejecutados](quality/README.md) | Aplicabilidad, origen obsoleto, sintaxis, no-op, imports, escape de rutas, aplicar y deshacer |
| 3. IA local | [Ejecución conservadora](evidence/ollama-inference.json), [propuesta real](evidence/ollama-proposal.json), [HTML de la propuesta](evidence/ollama-proposal.html), [guía](../LOCAL_AI.md) | Dos llamadas reales a Qwen2.5-Coder 3B CPU: una respuesta vacía y una propuesta Java generada a partir de un diagnóstico manual y validada por el agente |
| 4. Caché y métricas | [Detalle JSON](quality/report.json) | Primera petición MISS, segunda HIT mediante lógica real y stub determinista; NO es ahorro de tokens medido con un servicio real |
| 5. Informe interactivo | [Resultado del proyecto externo](evidence/demo-report.html) | HTML generable de manera autónoma, propuestas en paralelo y metadatos trazables |
| 6. Aplicación y undo | [Casos S07 y S08](quality/report.json) | Operación sobre archivo temporal y restauración SHA-256 byte por byte |
| 7. Arquitectura interactiva | [Web estática](../../showcase/index.html), [Mermaid](architecture/architecture.mmd) | El modelo está **dentro** del agente, que gestiona contexto, validación y feedback |
| 8. Suite reproducible | `scripts/run_showcase.ps1`, [manifiesto SHA](manifest.json) | Tests Python, verificación web, evidencias con hashes y comprobación de medios |
| 9. Presentación de producto | [Website](../../showcase/README.md), [screenshots](screenshots/README.md) | HTML/CSS/JS independiente de servicios externos y adaptado a escritorio/móvil |
| 10. Kit LinkedIn | [PDF](media/CodeGuardian_LinkedIn_Carousel.pdf), [vídeo MP4](media/CodeGuardian_Technical_Showcase_36s.mp4), [post](../LINKEDIN_LAUNCH.md) | Carrusel de 8 páginas y vídeo subtitulado de 36 s, con ambientación original y sin material de terceros |

El paquete completo puede descargarse como
**[CodeGuardian Technical Showcase Kit (ZIP)](media/CodeGuardian_Technical_Showcase_Kit.zip)**.
Incluye los dos medios, las capturas originales, la web, la documentación,
los scripts de reproducción y las evidencias. Se genera a partir del contenido
local, sin claves ni credenciales.

## Verificación registrada

Se han ejecutado controles **reales sobre código de producción de CodeGuardian**,
no una presentación con números inventados:

- **9/9** validaciones deterministas locales, incluyendo aceptación, rechazo,
  aplicación, undo y comportamiento de caché.
- **4/4** pruebas de contrato sobre un método Java existente de
  `ZipArchiveInputStream.java` en Apache Commons Compress, versión fijada
  `rel/commons-compress-1.28.0`. Los cambios son escenarios deliberadamente
  construidos; **no** se han generado con un LLM ni proceden de SonarQube.
- El repositorio Apache original permanece intacto según SHA-256 antes/después.
- **Inferencia real local:** Qwen2.5-Coder 3B devolvió `IssueBatchDecision`
  conforme al esquema, con cero incidencias detectadas. No se debe interpretar
  como evidencia de corrección de código. El ensayo CPU aislado consumió
  **443 tokens en total** y **4,273 segundos** según el registro de Ollama.
- **Reemplazo realmente generado por IA:** ante un diagnóstico redactado
  para una prueba controlada (NO un hallazgo SonarQube), Qwen2.5-Coder 3B
  generó una propuesta de mensaje `IOException` diferente de la propuesta
  manual anterior. CodeGuardian validó el JSON estructurado, verificó la
  correspondencia del bloque y aceptó **1/1 propuesta**. Se observaron
  **746 tokens** y **14,290 s**; el original Apache sigue intacto.
  [Registro literal con prompt, salida y validaciones](evidence/ollama-proposal.json).
- El PDF, el vídeo y el código de la landing se distribuyen dentro de este mismo
  repositorio, con un manifiesto de integridad generado localmente.

Los resultados exactos, la fecha y los hashes se encuentran en
`quality/report.json`, `evidence/demo-summary.json` y `manifest.json`.

## Reproducir la demo completa

Desde la raíz de CodeGuardian en Windows PowerShell:

```powershell
.\scripts\run_showcase.ps1
```

Requiere Python, Git, dependencias de `codeguardian-core/requirements.txt`,
Pillow, ReportLab y FFmpeg para regenerar los medios. PyMuPDF es opcional para
comprobar el número de páginas. El script prepara
las dependencias Python en `.venv`, ejecuta los análisis sin tocar los archivos
originales del proyecto Apache, pasa las pruebas, crea el PDF/MP4 y genera un
manifiesto SHA-256, capturas reales de navegador cuando están disponibles
Chrome/Edge y Node, y paquete ZIP verificado. Con `-Offline` reutiliza
el checkout Apache ya preparado.

Para ejecutar por partes:

```powershell
.\.venv\Scripts\python.exe scripts\showcase_verify.py
.\.venv\Scripts\python.exe scripts\showcase_demo.py --no-clone
.\.venv\Scripts\python.exe -m pytest -q codeguardian-core\tests
.\.venv\Scripts\python.exe docs\showcase\media\generate_media.py
.\.venv\Scripts\python.exe scripts\showcase_audit.py
```

Para visualizarlo, abre `showcase/index.html` (modo offline con importación
manual de JSON) o sirve la raíz con un servidor HTTP Python:

```powershell
.\.venv\Scripts\python.exe -m http.server 8000
```

Visita `http://localhost:8000/showcase/` para ver métricas procedentes de los
JSON, arquitectura interactiva, recorrido y comparador.

## Limitaciones y honestidad de la evidencia

- Las sugerencias Java del caso Apache son **escenarios controlados** para
  ejercitar el validador; no demuestran que CodeGuardian haya descubierto una
  incidencia real por sí solo ni que la reparación sea semánticamente correcta.
- No se ha ejecutado un PR de Bitbucket completo, una compilación Maven
  del proyecto Apache o un pipeline Jenkins/SonarQube **salvo que un resultado
  verificable de esos servicios se adjunte expresamente**.
- La prueba del caché emplea un *stub* de modelo; sus estadísticas no
  representan precio, latencia ni tokens de inferencia real. Existe **otra**
  prueba independiente con una llamada real a Ollama sobre código Apache,
  documentada en `evidence/ollama-inference.json`; retornó cero propuestas.
- La propuesta real de `evidence/ollama-proposal.json` procede de un
  **diagnóstico manual explícito** que pedía reformular un mensaje. Comprueba
  el contrato de generación + validación, pero no la capacidad autónoma de
  detectar errores ni la equivalencia semántica o compilación Java.
- El vídeo es una **explicación visual diseñada a partir de pruebas**; no es una
  grabación ficticia de un pipeline ni un testimonio de clientes.
- La verificación de aplicabilidad y de sintaxis no sustituye una batería
  de tests funcionales, una revisión humana o una auditoría de seguridad.

## Ruta recomendada para publicar en LinkedIn

1. Publicar el **PDF de 8 páginas** como documento junto con el post técnico
   de `docs/LINKEDIN_LAUNCH.md`.
2. Publicar el vídeo corto en otra publicación o incluirlo en una presentación
   del proyecto. El formato es 1280 × 720, H.264/AAC, 36 s.
3. Enlazar la rama de GitHub que contenga estos cambios **solo después de
   publicarla**. Hasta entonces, esta rama y sus materiales son locales.
4. Añadir capturas originales de la web y del informe real, manteniendo siempre
   visibles etiquetas como `showcase_scenario`, `deterministic_stub` y
   la distinción entre pruebas locales y E2E externos.

**No se han realizado publicaciones externas ni se han requerido credenciales.**
