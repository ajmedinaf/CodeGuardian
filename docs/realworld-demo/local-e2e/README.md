# Ejecución Jenkins + SonarQube + CodeGuardian sobre Apache Commons Compress

Este circuito permite analizar **Apache Commons Compress 1.28.0** en una instancia local de Jenkins sin cuenta de Bitbucket y sin publicar comentarios en un repositorio. El job descarga la etiqueta oficial, comprueba el commit `852d9c23b94127feafc1649d9c7f13d4df338845`, compila el proyecto Maven, ejecuta una exploración **real** de SonarQube y espera la finalización de su Compute Engine. A continuación exporta las respuestas completas de incidencias no resueltas y prepara un JSON de incidencias Java para **CodeGuardian real** con `--sonar-json` y Ollama. Las propuestas que aparecen en el informe son las que pasan las validaciones del agente.

## Revisión progresiva de todas las incidencias (versión posterior al build #5)

El build #5 fue deliberadamente limitado a **una incidencia** para demostrar
de extremo a extremo la detección, inferencia, parche, compilación y reversión.
**Esa limitación se ha eliminado**: `MAX_ISSUES=0` (valor predeterminado)
incluye *todas* las incidencias Java de producción con línea y clave reales.
Para el análisis histórico se identificaron **398 incidencias y 16 reglas**.
El selector no se restringe a las primeras reglas: prioriza hallazgos con
correcciones puntuales y recorre el resto, sin falsificar ni reescribir la
información original de SonarQube.

El orquestador `scripts/review_real_sonar_many.py` llama a CodeGuardian en
procesos aislados por incidencia, valida el resultado contra la clave original,
registra tanto las revisiones sin propuesta como los fallos y persiste un
checkpoint duradero. Así, una respuesta inválida o un timeout de Ollama no
cancela toda la cola; el siguiente build puede retomar revisiones ya terminadas
sin repetir inferencias para el mismo commit, issue y configuración de modelo.
El presupuesto predeterminado es `REVIEW_SECONDS=2100` por build (35 minutos),
**no un máximo artificial de incidencias**. Se puede ajustar desde Jenkins
o con `run --review-seconds N`; los hallazgos aún pendientes se identifican
explícitamente en `review-summary.json` y `review-progress.json`. La opción
`--max-issues N` acota voluntariamente la cola si es necesario.

Las propuestas realmente aceptadas se registran en `codeguardian-results.json`
y `codeguardian-report.html`. Después, `verify_patch.py` intenta **cada parche
por separado**, usa el CLI de aplicación real de CodeGuardian, ejecuta Maven
`-DskipTests test-compile`, guarda un log y comprueba que deshacer el parche
restaura el archivo byte a byte. En las ejecuciones actuales, Jenkins añade
`--run-focused-tests`: si existe una clase JUnit correspondiente al archivo
modificado, ejecuta `mvn -Dtest=NombreClaseTest test` y archiva un log separado.
Un parche que compila pero falla JUnit se clasifica como `TEST_FAILED`, no como
corrección verificada. Un parche sin pruebas correspondientes queda señalado
explícitamente como **sin verificación funcional**. Una restauración insegura
aborta las comprobaciones posteriores. La cantidad de issues seleccionados
**no equivale** a la cantidad revisada por IA, aceptada ni compilada.

Para recorrer progresivamente toda la cola sin lanzar manualmente cada build,
se puede ejecutar el siguiente comando **en primer plano**, desde la raíz
de CodeGuardian y con el Jenkins local ya preparado:

```powershell
$env:JENKINS_API_TOKEN = 'unused-local-jenkins-no-auth'
.\.venv\Scripts\python.exe scripts\local_e2e_pipeline.py --jenkins-user showcase run-all --max-issues 0 --max-builds 8 --review-seconds 2100
```

`run-all` espera los resultados reales de cada build, descarga los artefactos
de Jenkins y lanza el siguiente mientras queden incidencias elegibles. Se
detiene al completar la cola, al alcanzar `--max-builds` o si dos builds
seguidos no pueden procesar nuevas incidencias (`--stall-runs`). Los resultados
`UNSTABLE` por parches que no compilan se conservan para revisión, pero un
fallo de infraestructura o una restauración insegura detiene el proceso.
El valor de `JENKINS_API_TOKEN` mostrado es solo el marcador del Jenkins
**local sin autenticación**, nunca una credencial válida para una instancia
expuesta. La inferencia CPU de centenares de incidencias puede requerir varias
ejecuciones; en todo momento quedan diferenciadas las procesadas, pendientes
y fallidas en los JSON de progreso.

Esta mejora **no altera el análisis histórico ni las evidencias del build #5**;
los nuevos recuentos solo deben citarse desde un build posterior real que haya
concluido y cuyos JSON estén archivados. Los builds históricos #5, #6 y #7 no
ejecutaron JUnit dentro del pipeline; la auditoría JUnit del #7 fue posterior
y sus resultados están archivados por separado. Ni pasar JUnit ni compilar
demuestra equivalencia semántica formal.

## Evidencia real adicional: Jenkins #7 y pruebas funcionales posteriores

Jenkins **#7 UNSTABLE**, SonarQube CE **SUCCESS**: 398 incidencias Java
elegibles; 35 intentadas por el modelo, 28 análisis completados, 7 fallidos,
363 pendientes y 6 propuestas aceptadas. Maven `test-compile` pasó para 4
parches y falló para 2; las 6 fuentes se restauraron byte a byte.

Una comprobación independiente **posterior al build**, utilizando el mismo
verificador de CodeGuardian con `--run-focused-tests`, encontró que **3 de los
4 parches compilables fallan pruebas JUnit existentes**. El cuarto no disponía
de una clase de test correspondiente: no puede calificarse de corrección
funcionalmente probada. Después de deshacer los parches, el código Apache
original superó **93 tests JUnit, 0 fallos, 0 errores**.

La evidencia está en
`runs/codeguardian-apache-local-e2e-7/post-build-functional-validation/`.
El PDF `CodeGuardian_IEEE_Analisis_Multiple_Jenkins_SonarQube_7.pdf` distingue
el pipeline histórico de la auditoría posterior. Los `.patch` compilados son
solo propuestas de revisión: sus metadatos señalan cuáles fallaron JUnit;
**no se aplicaron permanentemente**. Los 363 hallazgos pendientes no se cuentan
como analizados ni corregidos.

## Componentes y requisitos

El Jenkinsfile preparado para un trabajo **Pipeline** se encuentra en [Jenkinsfile](Jenkinsfile). Se usa como definición en línea mediante la API REST de Jenkins; no requiere Jenkinsfile en el checkout de Apache.

* Jenkins accesible desde Windows en `http://localhost:8080`, con los plugins Pipeline y Credentials Binding. El contenedor `cg-real-jenkins` debe disponer de `bash`, `git`, `mvn`, `python3`, `unzip` y Java. La instancia demostrativa tiene la seguridad de Jenkins deshabilitada **solo para uso local**, nunca para producción.
* SonarQube publicado en el host en el puerto `9000` y accesible desde Jenkins mediante `http://cg-real-sonarqube:9000` en la red Docker `cg-real-net`. La versión Community escanea la rama de trabajo y comunica los hallazgos existentes del proyecto; no ofrece información de PR comercial.
* Jenkins Credentials Store: crear una credencial **Secret text** con ID exacto `sonarqube-token` y el token de análisis generado en la pantalla *My Account → Security* de SonarQube. Jenkins lo inyecta como `SONAR_TOKEN`; el pipeline evita registrarlo en argumentos, artefactos y scripts.
* Ollama y el modelo `qwen2.5-coder:3b` accesibles desde el contenedor Jenkins. Valor predeterminado del job: `http://host.docker.internal:11435`, comprobado desde `cg-real-jenkins`. Se puede escoger un puerto distinto como parámetro al ejecutar.
* Acceso a GitHub público para obtener el commit Apache y repositorios Maven para las dependencias y el SonarScanner Maven plugin.

No es necesario un token Bitbucket ni una credencial OpenAI. El código de Apache se consulta en el tag fijado sin modificaciones.

## Preparación y ejecución

Desde la raíz de este repositorio, en PowerShell:

```powershell
python scripts/local_e2e_pipeline.py doctor --docker
python scripts/local_e2e_pipeline.py sync-agent --jenkins-container cg-real-jenkins
python scripts/local_e2e_pipeline.py setup
python scripts/local_e2e_pipeline.py run
```

Si el contenedor tiene otro nombre, sustituye `cg-real-jenkins`. `sync-agent` crea un ZIP con los archivos Python **actuales del checkout** y los copia al volumen persistente de Jenkins; así se ejecuta esta versión local, sin depender de publicar la rama `feature` en GitHub.

`setup` pide el usuario y token de API de Jenkins si no están disponibles las variables `JENKINS_USER` y `JENKINS_API_TOKEN`. También admite la contraseña inicial de administrador para una instancia local recién creada. El secreto se lee oculto por consola, se usa únicamente para la solicitud REST y no queda guardado en el repositorio ni en la definición del job. Si el trabajo ya existe, actualiza su definición.

`run` inicia el pipeline real, espera su resultado y descarga las evidencias archivadas. Admite `--ollama-base-url`, `--ollama-model`, `--max-issues`, `--review-seconds` y `--sonar-project-key`. Por defecto se ponen **todas las incidencias elegibles en cola**; el modelo procesa tantas como admita el presupuesto temporal y la ejecución siguiente puede continuar con el checkpoint. Para enviar el trabajo sin esperar a que termine:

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
| `sonar-review-selection.json` | Subconjunto de una incidencia original realmente detectada, sin alterar su clave, regla, mensaje o ubicación |
| `codeguardian-results.json` | Propuestas generadas por Ollama y admitidas por CodeGuardian |
| `codeguardian-report.html` | Informe de diferencias antes/después generado por CodeGuardian |
| `model-patch-verification.json` | Aplicación temporal, diff, resultado `test-compile`, undo y hashes SHA-256 de la fuente |
| `model-patch-maven.log` | Salida real de Maven al compilar el parche; **no** es una ejecución de JUnit |
| `model-patch-maven-002.log`, etc. | Salida Maven de los siguientes parches, cada uno con aplicación y undo independientes |
| `model-patch-maven-002-tests.log`, etc. | Salida JUnit focalizada cuando `--run-focused-tests` encuentra una clase existente (nuevos builds) |
| `review-summary.json` | Recuento real de incidencias procesadas, con/sin propuesta, fallos y pendientes |
| `review-progress.json` | Estado por clave Sonar, número de intentos, errores y avance del análisis |
| `provenance.json` | Commit, project key, analysis ID, número del build, incidencias Sonar totales/exportadas y propuestas |

`run` y `collect` descargan los artefactos al directorio `docs/realworld-demo/local-e2e/runs/<job>-<número>` y generan `jenkins-build-api.json` con los campos observados del registro de Jenkins. Para abrirlos directamente:

```text
http://localhost:8080/job/codeguardian-apache-local-e2e/BUILD_NUMBER/api/json
http://localhost:8080/job/codeguardian-apache-local-e2e/BUILD_NUMBER/artifact/evidence/codeguardian-report.html
```

La exportación puede contener cero incidencias o CodeGuardian puede aceptar cero propuestas. El número de sugerencias no se presupone. Los controles de aplicabilidad del agente no prueban equivalencia funcional ni que la propuesta se haya compilado; los hallazgos SonarQube deben citarse con su clave real.

## Diagnóstico

Si Jenkins no puede alcanzar `cg-real-sonarqube:9000`, comprueba que ambos contenedores pertenecen a la red `cg-real-net`. Si Sonar responde HTTP 401/403, revisa los permisos del token guardado con ID `sonarqube-token`. Si Ollama falla, comprueba `/api/tags` desde Jenkins con el endpoint `host.docker.internal:11435`. Si falta `agent.zip`, vuelve a ejecutar `sync-agent`. Si Maven no puede descargar dependencias o falla la compilación, el pipeline falla y conserva los artefactos emitidos hasta ese punto.

El archivo original [../Jenkinsfile](../Jenkinsfile) documenta la integración de Bitbucket PR; este es un circuito local adicional, con trazabilidad de SonarQube y del análisis real.

## Historial de preparación y primer intento (16/11/2026)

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
**En aquella primera ejecución fallida no hubo análisis SonarQube CE ni issues
detectados**; no debe confundirse con la ejecución #5, que sí concluyó con
éxito y se documenta al final de esta guía.

### Autenticación inicial (ya realizada para el build #5)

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
.\.venv\Scripts\python.exe -m pip install reportlab
.\.venv\Scripts\python.exe scripts\build_ieee_real_report.py docs\realworld-demo\local-e2e\runs\codeguardian-apache-local-e2e-5 --output docs\realworld-demo\local-e2e\CodeGuardian_IEEE_Analisis_Real_Jenkins_SonarQube.pdf
```

El generador rechaza explícitamente builds fallidos, resultados CE fallidos,
issues no procedentes de `/api/issues/search` y ausencia de trazabilidad.
Una propuesta validada como aplicable **no** se considera compilada ni
funcionalmente equivalente hasta ejecutar esas comprobaciones por separado.

Al terminar la demostración, revoca el token de usuario en SonarQube y
elimina la credencial `sonarqube-token` de Jenkins si ya no necesitas este
entorno local. No se ha publicado nada en Bitbucket ni GitHub.

## Actualización: ejecución completa confirmada, build Jenkins #5

La configuración anterior se ha ejecutado realmente con resultado
**SUCCESS**, no únicamente como preparación. El 16 de noviembre de 2026
se completó el build número 5 del job local de CodeGuardian.

| Fase verificada | Resultado observado |
| --- | --- |
| Checkout Apache Commons Compress 1.28.0 | SHA 852d9c23b94127feafc1649d9c7f13d4df338845 confirmado |
| Compilación Maven inicial | BUILD SUCCESS |
| SonarScanner Maven | ANALYSIS SUCCESSFUL |
| SonarQube Compute Engine | SUCCESS |
| Total de issues detectados por SonarQube | 501 |
| Issues exportados de fuentes Java | 398 |
| Incidencias Java enviadas al LLM | 1, de regla java:S9354 |
| Propuestas generadas y admitidas por CodeGuardian | 1 |
| Compilación Maven del parche | BUILD SUCCESS |
| Undo del parche | Fuente original restaurada, SHA-256 idéntico |

La incidencia auténtica de SonarQube es
**4bfd80cc-c062-4002-9f2f-5b5c14c33ad0**, regla **java:S9354**,
severidad **MAJOR**, en **ClassBands.java:845**. El análisis estático
señaló que restar dos enteros en el comparador puede desbordarse.
La propuesta escrita por Qwen2.5-Coder 3B y aceptada por CodeGuardian
reemplazó esa resta por **Integer.compare**. El archivo Java modificado
se compiló con Maven test-compile y luego se deshizo.

La selección de un solo issue es **deliberada y está documentada**;
no significa que se hayan propuesto soluciones para los 398. Los
398 hallazgos son observaciones de análisis estático, no 398 defectos
funcionales confirmados. La ejecución Maven compila las pruebas pero
**no ejecuta JUnit**.

Los resultados originales y los logs están archivados en
[runs/codeguardian-apache-local-e2e-5/](runs/codeguardian-apache-local-e2e-5/).
El paper de dos columnas, basado únicamente en esta ejecución,
se encuentra en
[CodeGuardian_IEEE_Analisis_Real_Jenkins_SonarQube.pdf](CodeGuardian_IEEE_Analisis_Real_Jenkins_SonarQube.pdf).
Incluye claves originales, severidades, estadísticas, código antes/después,
compilación y referencias bibliográficas.

Para ver el build local de Jenkins:
http://localhost:8080/job/codeguardian-apache-local-e2e/5/

El estado de Jenkins, los registros y las respuestas de SonarQube
proceden de servicios reales de esta máquina; no son datos sintéticos
generados para el paper. No se ha realizado ningún push a Apache,
Bitbucket o GitHub.
