# Ejecución Jenkins + SonarQube + CodeGuardian sobre Apache Commons Compress

Este circuito permite analizar **Apache Commons Compress 1.28.0** en una instancia local de Jenkins sin cuenta de Bitbucket y sin publicar comentarios en un repositorio. El job descarga la etiqueta oficial, comprueba el commit `852d9c23b94127feafc1649d9c7f13d4df338845`, compila el proyecto Maven, ejecuta una exploración **real** de SonarQube y espera la finalización de su Compute Engine. A continuación exporta las respuestas completas de incidencias no resueltas y prepara un JSON de incidencias Java para **CodeGuardian real** con `--sonar-json` y Ollama. Las propuestas que aparecen en el informe son las que pasan las validaciones del agente.

## Componentes y requisitos

El Jenkinsfile preparado para un trabajo **Pipeline** se encuentra en [Jenkinsfile](Jenkinsfile). Se usa como definición en línea mediante la API REST de Jenkins; no requiere Jenkinsfile en el checkout de Apache.

* Jenkins accesible desde Windows en `http://localhost:8080`, con los plugins Pipeline y Credentials Binding. El contenedor debe disponer de `bash`, `git`, `mvn`, `python3`, `unzip` y Java; el Dockerfile de `codeguardian-infra` contiene esas herramientas. También necesita acceso HTTP a SonarQube y Ollama.
* SonarQube publicado en el host en el puerto `9000` (desde Docker: `http://host.docker.internal:9000`), accesible desde Jenkins, con una cuenta capaz de ejecutar análisis. La versión Community escanea la rama de trabajo y comunica los hallazgos existentes del proyecto; no ofrece información de PR comercial.
* Jenkins Credentials Store: crear una credencial **Secret text** con ID exacto `sonarqube-token` y el token de análisis generado en la pantalla *My Account → Security* de SonarQube. Jenkins lo inyecta como `SONAR_TOKEN`; el pipeline evita registrarlo en argumentos, artefactos y scripts.
* Ollama y el modelo `qwen2.5-coder:3b` accesibles desde el contenedor Jenkins. Valor predeterminado del job: `http://host.docker.internal:11434`, comprobado desde el contenedor `cg-real-jenkins` de esta demo. Se puede escoger un puerto distinto como parámetro al ejecutar.
* Acceso a GitHub público para obtener el commit Apache y repositorios Maven para las dependencias y el SonarScanner Maven plugin.

No es necesario un token Bitbucket ni una credencial OpenAI. El código de Apache se consulta en el tag fijado sin modificaciones.

## Preparación y ejecución

Desde la raíz de este repositorio, en PowerShell:

```powershell
python scripts/local_e2e_pipeline.py doctor --docker
python scripts/local_e2e_pipeline.py sync-agent --jenkins-container jenkins-blueocean
python scripts/local_e2e_pipeline.py setup --jenkins-url http://localhost:8080
python scripts/local_e2e_pipeline.py run --jenkins-url http://localhost:8080
```

Si el contenedor tiene otro nombre, sustituye `jenkins-blueocean`. `sync-agent` crea un ZIP con los archivos Python **actuales del checkout** y los copia al volumen persistente de Jenkins; así se ejecuta esta versión local, sin depender de publicar la rama `feature` en GitHub.

`setup` pide el usuario y token de API de Jenkins si no están disponibles las variables `JENKINS_USER` y `JENKINS_API_TOKEN`. También admite la contraseña inicial de administrador para una instancia local recién creada. El secreto se lee oculto por consola, se usa únicamente para la solicitud REST y no queda guardado en el repositorio ni en la definición del job. Si el trabajo ya existe, actualiza su definición.

`run` inicia el pipeline real, espera su resultado y descarga las evidencias archivadas. Admite `--ollama-base-url`, `--ollama-model`, `--max-issues` y `--sonar-project-key`; el máximo inicial de cuatro incidencias limita la carga de inferencia. Para enviar el trabajo sin esperar a que termine:

```powershell
python scripts/local_e2e_pipeline.py run --no-wait
python scripts/local_e2e_pipeline.py collect
```

También es posible usar `setup --sync-agent --jenkins-container <nombre>` en una sola llamada. Conviene ejecutar `sync-agent` cada vez que cambie el código Python de CodeGuardian.

## Evidencia verificable

Cada ejecución archiva bajo **Jenkins → Job → Build → Artifacts → evidence/**:

| Artefacto | Procedencia |
| --- | --- |
| `apache-commit.txt` | SHA comprobado tras clonar la etiqueta Apache |
| `sonar-report-task.txt` | Metadatos emitidos por SonarScanner al subir el análisis |
| `sonar-ce-task.json` | Respuesta auténtica de `/api/ce/task` al confirmar estado `SUCCESS` |
| `sonar-issues.json` | Incidencias no resueltas bajo `src/main/java`, preservadas de `/api/issues/search`, con metadatos y recuentos |
| `sonar-issues.raw.json` | Todas las páginas originales de `/api/issues/search` y SHA-256 de cada respuesta HTTP, incluso las incidencias excluidas de la vista previa |
| `codeguardian-results.json` | Propuestas generadas por Ollama y admitidas por CodeGuardian |
| `codeguardian-report.html` | Informe de diferencias antes/después generado por CodeGuardian |
| `provenance.json` | Commit, project key, analysis ID, build URL, incidencias Sonar totales/exportadas y propuestas |

`run` y `collect` descargan los artefactos al directorio `docs/realworld-demo/local-e2e/runs/<job>-<número>` y generan `jenkins-build-api.json` con los campos observados del registro de Jenkins. Para abrirlos directamente:

```text
http://localhost:8080/job/codeguardian-apache-local-e2e/BUILD_NUMBER/api/json
http://localhost:8080/job/codeguardian-apache-local-e2e/BUILD_NUMBER/artifact/evidence/codeguardian-report.html
```

La exportación puede contener cero incidencias o CodeGuardian puede aceptar cero propuestas. El número de sugerencias no se presupone. Los controles de aplicabilidad del agente no prueban equivalencia funcional ni que la propuesta se haya compilado; los hallazgos SonarQube deben citarse con su clave real.

## Diagnóstico

Si Jenkins no puede alcanzar `host.docker.internal:9000`, comprueba la resolución del host Docker y la publicación del puerto Sonar. Si Sonar responde HTTP 401/403, revisa los permisos del token guardado con ID `sonarqube-token`. Si Ollama falla, comprueba `/api/tags` desde el contenedor Jenkins usando el mismo endpoint configurado en el job. Si falta `agent.zip`, vuelve a ejecutar `sync-agent`. Si Maven no puede descargar dependencias o falla la compilación, el pipeline falla y conserva los artefactos emitidos hasta ese punto.

El archivo original [../Jenkinsfile](../Jenkinsfile) documenta la integración de Bitbucket PR; este es un circuito local adicional, con trazabilidad de SonarQube y del análisis real.

## Estado de la instancia local preparada (16/11/2026)

Se han levantado dos contenedores independientes dentro de la red Docker
`cg-real-net`: `cg-real-sonarqube` (Community Build 26.11.0, puerto local 9000)
y `cg-real-jenkins` (Jenkins 2.541.3, puerto local 8080).
Los dos puertos están publicados **solo en 127.0.0.1**, no en toda la red.
También se ha iniciado Ollama CPU en `127.0.0.1:11435` y se ha comprobado
su acceso desde Jenkins a través de `host.docker.internal:11435`.

La compilación `mvn -DskipTests test-compile` del commit original de Apache
terminó **BUILD SUCCESS** en un contenedor Maven independiente. Jenkins
creó y ejecutó el trabajo `codeguardian-apache-local-e2e`: el build **#2**
verificó el commit, pero finalizó en **FAILURE** antes del análisis SonarQube
porque todavía faltaba el Secret Text `sonarqube-token`. Su historial y
log auténticos se conservaron en `runs/codeguardian-apache-local-e2e-2`.
**No hay todavía un análisis SonarQube CE ni issues Sonar detectados en esa
primera ejecución fallida**; esta evidencia no puede utilizarse para afirmar
lo contrario.

### Único paso de autenticación requerido

SonarQube necesita una credencial revocable para ejecutar el análisis y
consultar su Web API. Por seguridad, la contraseña debe introducirla la
persona propietaria directamente en su terminal:

```powershell
.\.venv\Scripts\python.exe scripts\provision_local_sonar.py
```

El script solo contacta con los servicios en `127.0.0.1`, pregunta la
contraseña ocultándola y crea un token de usuario en SonarQube que Jenkins
almacena cifrado con el ID `sonarqube-token`. No imprime la credencial ni la
guarda en archivos del repositorio. Si la instancia requiere un cambio de
contraseña inicial, entra primero en `http://localhost:9000`.

Una vez finalizada esa autenticación, el análisis completo se lanza con:

```powershell
$env:JENKINS_API_TOKEN = 'unused-local-jenkins-no-auth'
.\.venv\Scripts\python.exe scripts\local_e2e_pipeline.py --jenkins-user showcase run --ollama-base-url http://host.docker.internal:11435
```

`unused-local-jenkins-no-auth` es un valor de demostración para esta
instancia Jenkins con `useSecurity=false` y acceso local; **no** es una
credencial real y no debe usarse en un Jenkins público o corporativo.

Tras finalizar Jenkins con SUCCESS y Sonar CE con SUCCESS, el PDF académico
(IEEE A4, dos columnas) se genera solo a partir de esos artefactos reales:

```powershell
.\.venv\Scripts\python.exe scripts\build_ieee_real_report.py docs\realworld-demo\local-e2e\runs\codeguardian-apache-local-e2e-<BUILD> --output docs\realworld-demo\local-e2e\CodeGuardian_IEEE_Real_Jenkins_Sonar.pdf
```

El generador rechaza explícitamente builds fallidos, resultados CE fallidos,
issues no procedentes de `/api/issues/search` y ausencia de trazabilidad.
Una propuesta validada como aplicable **no** se considera compilada ni
funcionalmente equivalente hasta ejecutar esas comprobaciones por separado.

Al terminar la demostración, revoca el token de usuario en SonarQube y
elimina la credencial `sonarqube-token` de Jenkins si ya no necesitas este
entorno local. No se ha publicado nada en Bitbucket ni GitHub.