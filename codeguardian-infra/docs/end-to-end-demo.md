# Demo end-to-end: CodeGuardian y Apache Commons Compress

Esta guía explica cómo ejecutar una demostración **reproducible sobre una biblioteca Java real**: [Apache Commons Compress 1.28.0](https://github.com/apache/commons-compress), importada a un repositorio Bitbucket controlado por el usuario. La preparación del código externo, el commit fijado y la plantilla Jenkins están en [`docs/realworld-demo`](../../docs/realworld-demo/README.md).

**Estado de evidencia:** la plantilla y la receta están incluidas en este repositorio. Su existencia no acredita que se haya ejecutado el circuito con credenciales reales, ni que un modelo haya producido comentarios o métricas concretos.

## 1. Arquitectura del recorrido

```mermaid
flowchart TD
  A["Apache Commons Compress 1.28.0<br/>commit verificado"] --> B["Repositorio espejo en Bitbucket"]
  B --> C["PR: cambio en Java"]
  C --> D["Jenkins multibranch"]
  D --> E["Maven compile"]
  E --> F["SonarQube scanner"]
  F --> G["SonarQube Compute Engine<br/>espera indexación"]
  G --> H["CodeGuardian: contexto, LLM,<br/>validación y sincronización"]
  H --> I["Comentarios inline en Bitbucket"]
  H --> J["codeguardian-results.json"]
  H --> K["Pushgateway"]
  K --> L["Prometheus"]
  L --> M["Grafana"]
```

Jenkins orquesta las etapas y CodeGuardian es el **agente que invoca el LLM**. La validación de reemplazos y la publicación de comentarios pertenecen al agente.

## 2. Requisitos

- Git, Docker Engine y Compose para el entorno local.
- Acceso de Jenkins al espejo Bitbucket y su API; acceso HTTPS público al repositorio unificado de CodeGuardian en GitHub, que contiene `codeguardian-core`.
- Cuenta de Bitbucket con permisos para crear el espejo y abrir pull requests.
- OpenAI (`OPENAI_API_KEY`) o un modelo servido localmente por Ollama, además de acceso a Atlassian Rovo MCP.
- Jenkins con **SonarQube Scanner for Jenkins** y soporte de repositorios y pull requests de Bitbucket (por ejemplo, **Bitbucket Branch Source**), además de los componentes de la imagen.
- Jenkins con servidor SonarQube nombrado exactamente `SonarQube-Server`. El contenedor de CI debe resolver `sonarqube-server:9000` y `pushgateway:9091`.
- Maven, Java, `sonar-scanner-npm`, `git`, `curl` y `jq` dentro del agente de Jenkins. La imagen definida en `codeguardian-infra/Dockerfile` incluye el scanner npm; verifica su versión y compatibilidad con Node antes de ejecutar la demo.

Las credenciales de tipo **Secret text** del pipeline tienen estos IDs:

| ID de Jenkins | Uso |
| --- | --- |
| `sonarqube-token` | Autenticar el scanner y consultar el estado del Compute Engine |
| `openai-api-key` | Inyectar `OPENAI_API_KEY` solo cuando `CODEGUARDIAN_LLM_PROVIDER=openai` |
| `bitbucket_email` | Cuenta autorizada para comentarios en Bitbucket |
| `bitbucket-token` | Autorizar la API REST de Bitbucket y la sincronización de comentarios |
| `atlassian-mcp-auth-header` | Autenticación con Atlassian Rovo MCP |

Las credenciales no van en el `Jenkinsfile`. La cuenta que configura el multibranch necesita además acceso de checkout al repositorio de destino.

Para ejecutar la generación con IA local, configura `CODEGUARDIAN_LLM_PROVIDER=ollama`, `OLLAMA_MODEL` y `OLLAMA_BASE_URL` en la plantilla. El modelo debe estar descargado y el servidor Ollama debe admitir conexiones desde Jenkins. En Docker Desktop puedes utilizar `http://host.docker.internal:11434` cuando Ollama escucha en una interfaz accesible al contenedor. Consulta [la guía de IA local](../../docs/LOCAL_AI.md) para los comandos y las precauciones de red.

## 3. Arrancar la infraestructura

Desde `codeguardian-infra`, crea los volúmenes externos si aún no existen:

```bash
docker volume create infraestructura_jenkins-data
docker volume create infraestructura_sonarqube_logs
docker volume create infraestructura_sonarqube_data
docker volume create infraestructura_sonarqube_temp
docker volume create infraestructura_sonarqube_extensions
docker compose up -d --build
docker compose ps
```

| Servicio | Acceso desde el navegador | Nombre interno |
| --- | --- | --- |
| Jenkins | http://localhost:8080 | `jenkins-blueocean` |
| SonarQube | http://localhost:9000 | `sonarqube-server` |
| Pushgateway | http://localhost:9091 | `pushgateway` |
| Prometheus | http://localhost:9090 | `prometheus` |
| Grafana | http://localhost:3000 | `grafana` |

Los puertos `localhost` son para el navegador del anfitrión. Desde un contenedor hay que utilizar los nombres de servicio. La contraseña inicial de Grafana está configurada en `compose.yaml`; modifícala antes de exponer el servicio fuera del equipo.

## 4. Importar el proyecto real en Bitbucket

Sigue [la preparación del espejo](../../docs/realworld-demo/README.md), que utiliza el upstream oficial `apache/commons-compress`, la etiqueta `rel/commons-compress-1.28.0` y el commit `852d9c23b94127feafc1649d9c7f13d4df338845`.

La importación genera dos elementos distintos:

1. La rama `main`: código original + `Jenkinsfile` de demostración.
2. La rama `demo/review-compression`: cambio verificable en un archivo de `src/main/java` y, cuando proceda, pruebas asociadas.

Abre un PR Bitbucket desde la segunda rama hacia `main`. Los comentarios inline se publican contra ese PR; clonar el código original dentro de Jenkins sin incorporarlo al repositorio del PR impediría relacionar las líneas revisadas con Bitbucket.

La biblioteca proviene de Apache, bajo **Apache License 2.0**. Mantén `LICENSE.txt`, `NOTICE.txt` y los avisos de atribución. No se afirma colaboración ni afiliación oficial de Apache con CodeGuardian.

## 5. Configuración del trabajo Jenkins

1. Crea un trabajo **Multibranch Pipeline**, por ejemplo `CodeGuardian/commons-compress-realworld`.
2. Configura la fuente SCM **Bitbucket** apuntando al repositorio espejo, con credenciales de lectura.
3. Activa descubrimiento de pull requests y checkout del commit de origen del PR. Comprueba que Jenkins expone `CHANGE_ID`, `CHANGE_BRANCH` y la URL de origen.
4. Confirma que el `Jenkinsfile` está en la raíz del espejo y que su `BITBUCKET_WORKSPACE`, `AGENT_REPO_URL` y `AGENT_REPO_REF` son correctos. El valor inicial de `AGENT_REPO_REF` es `feature`, que todavía debe publicarse en GitHub; también puedes usar `main` una vez que integre los cambios del agente.
5. Configura el servidor `SonarQube-Server` en **Manage Jenkins → System → SonarQube servers** y sus credenciales. Verifica la resolución de `http://sonarqube-server:9000` desde Jenkins.
6. Ejecuta el descubrimiento de ramas y abre el trabajo correspondiente al PR, por ejemplo `PR-1`.

La plantilla solo ejecuta sus dos etapas principales cuando `changeRequest()` es verdadero. En un build de rama `main` sin PR ambas etapas aparecen omitidas.

## 6. Qué hace el Jenkinsfile

| Etapa | Operación | Verificación |
| --- | --- | --- |
| Analyze PR | `checkout scm` y detección de `pom.xml` | Se trabaja con las fuentes del espejo |
| Maven | `mvn -B -ntp -q -DskipTests test-compile` | Deben producirse `target/classes` y `target/test-classes`, sin ejecutar pruebas |
| SonarQube | Analiza `src/main/java` y `src/test/java` | El scanner crea `.scannerwork/report-task.txt` |
| Indexación | Consulta el estado del Compute Engine con el token de SonarQube | Espera `SUCCESS`, falla ante `FAILED` o timeout |
| CodeGuardian | Crea `data.json`, clona el repositorio unificado y ejecuta `python3 -u AIagent/codeguardian-core/agent.py --file data.json` | El agente obtiene hallazgos y produce propuestas validadas cuando procede |
| Publicación | Sincronización de comentarios y exportación opcional de JSON | Revisar PR Bitbucket y artefactos Jenkins |
| Métricas | Envío a Pushgateway | Consultar Prometheus y paneles Grafana |

El contrato de entrada contiene `pr_id`, `project_key`, `repo_slug` y `workspace`. El `project_key` del ejemplo incorpora el ID del PR para aislar el análisis de cada demostración en SonarQube Community (por ejemplo, `codeguardian-commons-compress_pr_1`) y coincide con la clave usada por el scanner. El agente realiza sus propias comprobaciones antes de publicar una propuesta; no se aplica código automáticamente.

El scanner de la edición Community puede analizar la copia del PR sin disponer del análisis especializado de pull requests de ediciones comerciales. **No interpretes los hallazgos sobre todo el proyecto como hallazgos exclusivos del diff**. Consulta los archivos y líneas específicos publicados en el PR.

## 7. Comprobaciones de ejecución

En una ejecución completa, verifica en este orden:

1. El job de Jenkins corresponde a un PR Bitbucket, contiene `CHANGE_ID` y se encuentra en el commit esperado.
2. Maven compila, SonarQube completa el cálculo y el proyecto aparece en la interfaz.
3. El agente termina sin errores y, si hay propuestas válidas, quedan en `codeguardian-results.json` y en los comentarios del PR.
4. Pushgateway muestra métricas `codeguardian_*`, Prometheus las consulta y Grafana las representa.

Ejemplos de consultas Prometheus (solo si la métrica existe en esa ejecución):

```promql
codeguardian_analysis_latency_seconds
codeguardian_analysis_total_tokens
codeguardian_sonar_findings_total
codeguardian_final_issues_total
codeguardian_comments_created_total
```

Las métricas no equivalen a medidas de mejora de rendimiento de la biblioteca. Un PR puede generar cero hallazgos, cero sugerencias o un conjunto de propuestas descartadas por las barreras de validación; esto debe reportarse tal cual.

## 8. Previsualización local desde hallazgos exportados

Para comprobar la generación y validación de propuestas **sin publicar comentarios en Bitbucket**, el agente admite `--sonar-json`. Necesita una exportación JSON de hallazgos SonarQube con rutas que existan en el checkout local, dependencias Python instaladas y `OPENAI_API_KEY` configurada. Esta ruta no ejecuta Jenkins ni envía métricas al Pushgateway.

Ejemplo en PowerShell, situado en la copia `codeguardian-commons-compress` (ajusta la ruta a tu checkout de CodeGuardian):

```powershell
curl.exe -fsS -u "$($env:SONARQUBE_AUTH_TOKEN):" "http://localhost:9000/api/issues/search?componentKeys=codeguardian-commons-compress_pr_1&ps=500" -o sonar-issues.json
python ..\CodeGuardian\codeguardian-core\agent.py --sonar-json sonar-issues.json --project-key codeguardian-commons-compress_pr_1 --preview-output codeguardian-results.json
```

Antes de ejecutar, configura `SONARQUBE_AUTH_TOKEN` y `OPENAI_API_KEY` en las variables de entorno de la sesión, sin guardarlas en el repositorio. El ejemplo recupera como máximo 500 hallazgos por página; si hay más, exporta las páginas restantes según la API de SonarQube. Revisa `codeguardian-results.json` y confirma en los logs el número de hallazgos admitidos y propuestas descartadas.

## 9. Problemas frecuentes

- **No aparece el trabajo PR:** revisa el plugin de Bitbucket, la credencial SCM, la política de descubrimiento y el webhook o escaneo periódico.
- **`withSonarQubeEnv` desconocido:** falta el plugin SonarQube Scanner for Jenkins o la integración de servidor.
- **Scanner sin acceso:** revisa `sonarqube-token`, `SONARQUBE_HOST_URL` y DNS dentro de la red Docker.
- **El análisis no figura en SonarQube:** inspecciona el log del scanner, `.scannerwork/report-task.txt` y la tarea del Compute Engine.
- **No clona CodeGuardian:** revisa `AGENT_REPO_URL`, que el branch `AGENT_REPO_REF` esté publicado en GitHub y que Jenkins disponga de acceso de red. El clonado del repositorio público no usa el token Bitbucket.
- **Sin comentarios:** comprueba primero que hay hallazgos pertinentes y propuestas que hayan superado la validación. Después revisa `BITBUCKET_WORKSPACE`, `repo_slug`, `CHANGE_ID` y accesos REST/MCP.
- **Sin métricas:** comprueba `PUSHGATEWAY_URL=pushgateway:9091`, `http://localhost:9091/metrics`, `http://localhost:9090/targets` y el datasource de Grafana `http://prometheus:9090`.

## 10. Evidencia para LinkedIn y límites del experimento

La publicación puede mostrar un diagrama de arquitectura, la procedencia y commit del repositorio, el PR con un cambio real, la ejecución de Jenkins, un hallazgo SonarQube, una propuesta validada y las métricas observadas. Anota fecha, ID de PR, revisión upstream y versiones de herramientas. Informa de los resultados efectivamente observados, aunque sean cero.

La compilación de la demo omite pruebas de Maven para mantener razonable la duración; ejecuta `mvn -B -ntp test` por separado antes de valorar la calidad del cambio. Una sugerencia que compila sigue requiriendo revisión humana y pruebas del caso de uso. Ninguna ejecución aislada acredita seguridad, corrección semántica o mejora cuantificada en producción.
