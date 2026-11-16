# CodeGuardian con inteligencia artificial local (Ollama)

CodeGuardian permite usar **OpenAI** o **Ollama** con los mismos contratos de propuesta, comprobación de parches, métricas e informe. Ollama se ejecuta en tu equipo: no requiere una API key de OpenAI y no cobra por tokens. El consumo de electricidad, memoria y tiempo de inferencia depende del modelo y del hardware.

## Usarlo ahora en Windows

Abre PowerShell dentro del repositorio CodeGuardian:

```powershell
$env:CODEGUARDIAN_LLM_PROVIDER = "ollama"
$env:OLLAMA_MODEL = "qwen3.6-fast:latest"
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11434"

.\.venv\Scripts\python.exe codeguardian-core\agent.py --check-llm
```

La comprobación consulta `/api/tags` para verificar que el servidor responde y que el nombre del modelo está instalado. **No ejecuta inferencias, descarga modelos ni necesita configurar Bitbucket.** Los modelos que ya estén instalados pueden verse con `ollama list`.

### Elegir modelo

Se recomienda empezar por un modelo que quepa en la VRAM para evitar descargas de memoria a RAM y latencias elevadas. La elección depende de la disponibilidad en [la biblioteca de Ollama](https://ollama.com/library).

| Modelo | Tamaño descargado aproximado | Uso sugerido |
| --- | ---: | --- |
| `qwen3.5:9b` | 6,6–7,6 GB | Punto de partida en GPU de 16 GB; buen margen para contexto |
| `qwen2.5-coder:14b` | 9 GB | Variante centrada en correcciones de código |
| `qwen3.6-fast:latest` | ~22 GB (instalado en el PC donde se preparó el proyecto) | Mayor capacidad potencial, pero excede 16 GB de VRAM |

Si quieres probar un modelo más ligero, puedes descargarlo explícitamente:

```powershell
ollama pull qwen3.5:9b
$env:OLLAMA_MODEL = "qwen3.5:9b"
```

No se realiza ninguna descarga al seleccionar un modelo. Ollama debe reconocer el nombre exacto del modelo instalado.

**Resultado de comprobación en el equipo de desarrollo:** Ollama respondió correctamente a `/api/version` y `/api/tags` y reconoció `qwen3.6-fast:latest`. Una inferencia mínima con ese modelo no terminó dentro de 150 segundos. Esto confirma conectividad y detección, pero **todavía no demuestra inferencia funcional ni aceleración GPU** con esa combinación. El modelo de unos 22 GB excede los 16 GB de VRAM; se recomienda probar `qwen3.5:9b` antes de aumentar el timeout o ampliar el contexto.

**Prueba posterior confirmada:** se descargó `qwen2.5-coder:3b` (1,9 GB) y se
ejecutó la función real `codeguardian.llm.generate_review` contra un fragmento
Java de Apache Commons Compress 1.28.0. La salida Pydantic fue
`{"issues":[]}` (cero propuestas), con **435 tokens de entrada, 8 de salida y
4,273 segundos**. El servidor Ollama original en `11434` seguía agotando
el timeout, así que se usó un **segundo servidor CPU limpio** en
`127.0.0.1:11435`, con Vulkan desactivado. La ejecución y los hashes
de procedencia están en [ollama-inference.json](showcase/evidence/ollama-inference.json).
Se ha demostrado inferencia local sin API, **no** una mejora de calidad o
una reparación compilada de Java.

En un segundo ensayo, con un diagnóstico manual que pedía mejorar el mensaje
de excepción de `ZipArchiveInputStream.closeEntry()`, el mismo modelo generó
una **propuesta propia**: `throw new IOException("The stream is closed in the ZIP archive context");`.
CodeGuardian confirmó su aplicabilidad contra el código Apache real (1/1),
con **746 tokens** y **14,290 s**. Este resultado está documentado, incluidos
el prompt, la respuesta y las decisiones del validador, en
[ollama-proposal.json](showcase/evidence/ollama-proposal.json). No es una
incidencia detectada por SonarQube ni una compilación Java demostrada.

### Analizar un repositorio sin Bitbucket

El análisis local necesita una **exportación JSON de hallazgos de SonarQube** y el código fuente correspondiente. Entra en el checkout del repositorio que quieras revisar y ejecuta el agente mediante su ruta absoluta:

```powershell
cd "C:\ruta\al\repositorio-objetivo"
& "C:\ruta\a\CodeGuardian\.venv\Scripts\python.exe" "C:\ruta\a\CodeGuardian\codeguardian-core\agent.py" `
  --sonar-json ".\sonar-issues.json" `
  --project-key "mi-proyecto" `
  --preview-output ".\codeguardian-results.json" `
  --preview-html ".\codeguardian-report.html"
```

Se conservará el comportamiento de validación y publicación local: no se modifica el código y **no se envían datos a OpenAI** al seleccionar Ollama. El informe HTML puede abrirse directamente en un navegador. Con cero hallazgos válidos, se genera un informe vacío sin llamadas al modelo.

## Parámetros disponibles

| Variable | Valor predeterminado | Función |
| --- | --- | --- |
| `CODEGUARDIAN_LLM_PROVIDER` | `openai` | `openai` o `ollama` |
| `OLLAMA_MODEL` | `qwen3.5:9b` | Nombre del modelo local instalado |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Dirección del servidor |
| `OLLAMA_TIMEOUT_SECONDS` | `300` | Tiempo máximo de respuesta |
| `OLLAMA_NUM_CTX` | `8192` | Ventana máxima de contexto solicitada |
| `OLLAMA_NUM_GPU` | Sin valor | Capas delegadas a GPU. `0` fuerza CPU, útil como diagnóstico si el backend de la GPU falla |
| `OLLAMA_THINK` | `false` | Desactiva el razonamiento extendido para dar prioridad a la salida JSON; puede activarse en modelos compatibles |
| `OLLAMA_MAX_OUTPUT_TOKENS` | `8192` | Límite máximo de generación |
| `OPENAI_MODEL` | `gpt-6.1-sol` | Modelo si el proveedor es OpenAI |
| `OPENAI_API_KEY` | Sin valor | Necesaria únicamente cuando el proveedor es OpenAI |

La selección se aplica tanto a la revisión de hallazgos como a la revisión opcional de optimización. Ambas llamadas usan respuestas JSON sujetas a un esquema Pydantic y fallan ante resultados incompatibles; **el uso de IA local no elimina la necesidad de validar las correcciones**. Las claves de caché incluyen el proveedor, el modelo y, para Ollama, la URL del servidor para evitar reutilizar resultados de sistemas distintos.

## Usar Ollama desde Jenkins con Docker

La plantilla `docs/realworld-demo/Jenkinsfile` admite configurar:

```groovy
CODEGUARDIAN_LLM_PROVIDER = 'ollama'
OLLAMA_MODEL = 'qwen3.6-fast:latest'
OLLAMA_BASE_URL = 'http://host.docker.internal:11434'
```

En este modo **no es obligatoria** la credencial Jenkins `openai-api-key`. SonarQube, Bitbucket y Atlassian siguen requiriendo sus respectivas credenciales.

Si Ollama se ejecuta en el Windows anfitrión y Jenkins dentro de Docker, el servidor debe aceptar conexiones desde el contenedor. La configuración por defecto que escucha solo en `127.0.0.1` no resulta accesible por `host.docker.internal`. Configura una dirección de escucha apropiada, permite el puerto 11434 únicamente desde la red de confianza y comprueba la conexión desde el contenedor. El archivo `codeguardian-infra/compose.yaml` añade la resolución de `host.docker.internal` para facilitarlo.

No expongas Ollama públicamente en Internet: su API local no proporciona autenticación incorporada. Si tu servidor Jenkins está en otra máquina, necesitará conectividad de red segura con el anfitrión del modelo.

### Comprobar la aceleración

Cuando el modelo esté respondiendo a una petición, `ollama ps` indica qué porcentaje del modelo se encuentra en CPU o GPU. En Windows la compatibilidad ROCm varía según la GPU; la RX 9070 XT no está incluida actualmente en la tabla oficial de ROCm para Windows de Ollama, aunque se contempla el backend Vulkan. Por ello hay que comprobar el resultado real y no asumir aceleración completa.

## Volver a OpenAI

```powershell
$env:CODEGUARDIAN_LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = Read-Host "Introduce tu API key"
.\.venv\Scripts\python.exe codeguardian-core\agent.py --check-llm
```

No se necesitan modificaciones de código para cambiar entre los dos proveedores.
