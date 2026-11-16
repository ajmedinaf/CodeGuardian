# Demostración de CodeGuardian sobre código real

Esta demo utiliza **Apache Commons Compress**, una biblioteca Java mantenida por Apache que implementa lectura y escritura de formatos de compresión y archivo (ZIP, TAR, 7z, GZIP, XZ, Zstandard y otros). Permite probar CodeGuardian sobre una base de código pública, mantenida por terceros, con implementación, pruebas y dependencias Maven reales.

La demo trabaja con una **copia importada a un repositorio Bitbucket propio**. La implementación de Apache no se incorpora al repositorio de CodeGuardian ni se presenta como trabajo original de CodeGuardian.

## Origen reproducible

| Campo | Valor |
| --- | --- |
| Proyecto original | [apache/commons-compress](https://github.com/apache/commons-compress) |
| Versión elegida | `rel/commons-compress-1.28.0` |
| Etiqueta anotada (objeto Git) | `d77a0630c5804303d9da34b4fc02478a8cd779de` |
| Commit fijado | `852d9c23b94127feafc1649d9c7f13d4df338845` |
| Licencia original | Apache License 2.0 |
| Construcción | Java + Maven, `pom.xml` en la raíz |
| Fuentes analizadas | `src/main/java` |
| Pruebas identificadas | `src/test/java` |
| Plantilla CI | [Jenkinsfile](Jenkinsfile) |
| Preparación en Windows | [prepare-demo.ps1](prepare-demo.ps1) |

El commit se comprobó contra el repositorio oficial, resolviendo la etiqueta anotada a su commit con `git rev-parse 'refs/tags/rel/commons-compress-1.28.0^{commit}'`. Los ficheros `LICENSE.txt`, `NOTICE.txt` y los avisos de cabecera del proyecto original deben permanecer en la copia, conforme a las condiciones de licencia. La demo no implica respaldo de Apache.

## Arquitectura de la demostración

```mermaid
flowchart LR
  A["Apache Commons Compress<br/>tag y commit fijados"] --> B["Copia en Bitbucket<br/>main + rama de cambio"]
  B --> C["Pull request<br/>con código Java modificado"]
  C --> D["Jenkins multibranch<br/>checkout PR + Maven"]
  D --> E["SonarQube<br/>análisis e indexación"]
  E --> F["CodeGuardian<br/>contexto + LLM + validación"]
  F --> G["Comentarios inline<br/>Bitbucket"]
  F --> H["codeguardian-results.json<br/>revisión local"]
  F --> I["Pushgateway"]
  I --> J["Prometheus"]
  J --> K["Grafana"]
```

El **agente CodeGuardian contiene la integración con el modelo**; la propuesta de corrección, su comprobación y su publicación forman parte de ese agente. Jenkins coordina el proceso y SonarQube entrega los hallazgos de análisis estático.

## Preparar la copia en Windows (PowerShell)

1. Crea en Bitbucket un repositorio **vacío y privado o público**, por ejemplo `codeguardian-commons-compress`, en tu workspace. No añadas un README automático, para mantener el historial original al importar.
2. Desde la raíz del repositorio CodeGuardian, ejecuta:

```powershell
.\docs\realworld-demo\prepare-demo.ps1 `
  -Workspace "TU_WORKSPACE" `
  -BitbucketRepoUrl "https://bitbucket.org/TU_WORKSPACE/codeguardian-commons-compress.git"
```

El script clona solamente la etiqueta especificada, verifica el SHA-1, crea la rama local `main`, añade el remoto Bitbucket y genera un `Jenkinsfile` configurado. No publica información ni altera el repositorio original de Apache.

3. Revisa el `Jenkinsfile` generado, especialmente `AGENT_REPO_REF` y las credenciales del agente. Por defecto usa el repositorio público unificado `https://github.com/medinafdzz/CodeGuardian.git` en la rama `feature`. Esa rama debe estar publicada en GitHub antes de ejecutar Jenkins; si el trabajo ya se integró en `main`, selecciona `-AgentRepoRef main` al preparar la demo. Después confirma y sube el punto de partida:

```powershell
cd ..\codeguardian-commons-compress
git add Jenkinsfile
git commit -m "Configure CodeGuardian review pipeline"
git push -u bitbucket main
```

4. Crea la rama que realmente quieres revisar:

```powershell
git switch -c demo/review-compression
```

Realiza una modificación **pequeña, verificable y localizada en código de producción** dentro de `src/main/java`, preferiblemente acompañada por una prueba. Puedes documentar una mejora real de legibilidad, comprobación de entrada o comportamiento de error, sin alterar APIs públicas arbitrariamente. El análisis estático puede no detectar hallazgos nuevos tras cualquier cambio; evita prometer resultados predeterminados.

```powershell
mvn -B -ntp -DskipTests compile
git add src/main/java src/test/java
git commit -m "Review compression parsing behavior"
git push -u bitbucket demo/review-compression
```

Abre en **Bitbucket** un pull request desde `demo/review-compression` hacia `main`. La rama y el PR deben pertenecer al espejo en Bitbucket; un PR abierto directamente en GitHub no activa la sincronización de comentarios Bitbucket implementada actualmente.

## Probar con inteligencia artificial local

La plantilla Jenkins permite elegir `CODEGUARDIAN_LLM_PROVIDER = 'ollama'` y configurar el modelo con `OLLAMA_MODEL`. En esta modalidad no se requiere la credencial `openai-api-key`; se mantienen las de SonarQube, Bitbucket y Atlassian MCP. El contenedor Jenkins debe poder acceder al Ollama que está ejecutándose en el equipo anfitrión a través de `OLLAMA_BASE_URL = 'http://host.docker.internal:11434'`.

Para una prueba inicial más sencilla, usa `--sonar-json` en el repositorio objetivo con Ollama ejecutándose en Windows. Generará el JSON validado y el informe HTML sin necesidad de configurar el circuito de Jenkins. Consulta [la guía de IA local](../LOCAL_AI.md) para ejecutar la comprobación `--check-llm`, elegir modelo y verificar la aceleración de tu GPU.

## Pruebas y resultados

El `Jenkinsfile` analítico:

1. Obtiene el commit del PR y compila con Maven sin ejecutar tests (modo rápido).
2. Analiza `src/main/java` y registra `src/test/java` en SonarQube.
3. Espera a que el Compute Engine de SonarQube finalice la indexación, antes de consultar los hallazgos.
4. Clona `codeguardian-core`, carga las credenciales desde Jenkins y ejecuta el agente contra el PR.
5. Archiva `codeguardian-results.json`, cuando el agente lo genera, y expone las métricas a través de Pushgateway.

La compilación con `-DskipTests` **no equivale** a ejecutar las pruebas del proyecto. Para evaluar la modificación de fuente antes de mostrarla públicamente, ejecuta por separado `mvn -B -ntp test` o el conjunto de comprobaciones del proyecto en un entorno con dependencias Maven disponibles.

Si SonarQube devuelve cero hallazgos o el modelo no produce reemplazos válidos, CodeGuardian puede terminar sin comentarios nuevos. La validación de sintaxis, compilación o aplicabilidad del parche no demuestra equivalencia funcional.

## Evidencia para una publicación técnica en LinkedIn

Cuando la ejecución externa termine correctamente, captura **datos observados**, anotando el commit analizado, el identificador del PR y la fecha:

| Evidencia | Qué permite comprobar |
| --- | --- |
| SHA y rama del repositorio importado | Reproducibilidad y procedencia del código |
| Pull request en Bitbucket | Diferencia real de código bajo revisión |
| Jenkins: Maven + SonarQube + agente | Secuencia de orquestación |
| SonarQube: proyecto y hallazgos | Entradas que recibió el agente |
| Resultado JSON y comentarios del PR | Sugerencias que superaron las comprobaciones |
| Grafana y métricas del mismo run | Observabilidad del proceso |

Presentación propuesta: **«CodeGuardian aplicado a Apache Commons Compress 1.28.0 (copia independiente para demostración)»**. Distingue los resultados medidos de los mecanismos implementados. No atribuyas hallazgos, mejoras de rendimiento, cobertura ni aprobaciones de terceros sin evidencia de esa ejecución.

La configuración de Jenkins, SonarQube, Bitbucket y observabilidad se explica paso a paso en la [guía de extremo a extremo](../../codeguardian-infra/docs/end-to-end-demo.md).
