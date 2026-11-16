# Exportación verificable de hallazgos de SonarQube

El script [`scripts/sonar_real_export.py`](../../scripts/sonar_real_export.py) consulta **una instancia real de SonarQube** mediante `GET /api/issues/search`. Recupera todas las páginas, confirma la autenticación con `/api/authentication/validate` y guarda los objetos originales de SonarQube, junto con sus respuestas de API. No crea ni simula defectos; una respuesta auténtica con cero hallazgos produce `"issues": []`.

## Requisitos y uso en PowerShell

SonarQube debe haber terminado el análisis e indexación del proyecto. Para una ejecución real con Apache Commons Compress, utiliza la clave **exacta** que Jenkins haya registrado en `SONARQUBE_PROJECT_KEY` (por ejemplo, `codeguardian-commons-compress_pr_12`). El puerto `9000` debe ser accesible desde Windows. Define `SONARQUBE_AUTH_TOKEN` o `SONAR_TOKEN` como variable de entorno mediante el mecanismo de credenciales habitual; **no introduzcas el token en la URL, los argumentos, el repositorio ni en una captura de consola**.

En la raíz de CodeGuardian:

```powershell
python .\scripts\sonar_real_export.py `
  --url http://localhost:9000 `
  --project-key codeguardian-commons-compress_pr_12 `
  --path-prefix src/main/java/ `
  --suffix .java `
  --output .\sonar-issues.json
```

Por defecto se consultan solo hallazgos no resueltos (`resolved=false`), con hasta 500 registros por página. El script comprueba el número `total` anunciado por SonarQube, la continuidad de las páginas, las claves únicas, la pertenencia al proyecto y los permisos. Una paginación incompleta, un HTTP 401/403 o una autenticación inválida provocan **error y ningún archivo nuevo**. Las solicitudes rechazadas no se convierten en una falsa exportación vacía. El límite operativo inicial es 10 000 hallazgos: si SonarQube supera esa cantidad, reduce el alcance del análisis antes de repetir la consulta.

Para un proyecto distinto, elimina `--path-prefix` y `--suffix` o cámbialos. Puedes añadir `--severity CRITICAL,MAJOR`, `--include-resolved`, `--page-size 100`, o `--checkout-commit <SHA>` para identificar el checkout utilizado, indicando que dicho SHA lo aporta el operador y que el script **no demuestra** por sí mismo que coincida con el análisis de SonarQube. Se acepta HTTP para `localhost` y `127.0.0.1`; para otro servidor utiliza HTTPS, o `--allow-http` únicamente cuando la red aislada lo justifique.

## Archivos y procedencia

El comando genera dos artefactos independientes:

| Archivo | Contenido | Interpretación |
| --- | --- | --- |
| `sonar-issues.json` | `issues`: objetos SonarQube originales que superan los filtros; `export_metadata`: origen, fecha UTC, clave, filtros y recuentos | Entrada directa de CodeGuardian `--sonar-json` |
| `sonar-issues.raw.json` | `pages`: todas las respuestas originales de `/api/issues/search`, incluso los registros descartados por filtros, con SHA-256 de los bytes HTTP de cada respuesta | Evidencia cruda del intercambio con SonarQube |

Los recuentos `api_total`, `fetched_count`, `exported_count` y `filtered_count` permiten reconciliar el total recuperado con el conjunto entregado al agente. `structurally_preview_eligible_count` indica los elementos que tienen línea y severidad admitidas por el código actual. **No es el número de problemas finalmente analizados ni corregidos**: CodeGuardian descarta archivos que no existan en el checkout y procesa como máximo `CODEGUARDIAN_MAX_ISSUES` (35 por defecto). SonarQube puede devolver hallazgos a nivel de archivo sin `textRange` o con severidades incompatibles que la vista previa omita. Las respuestas completas permanecen en el archivo `raw` para auditoría.

`api_total` corresponde exclusivamente a la consulta realizada para `componentKeys=<project-key>` y, por defecto, `resolved=false`. No debe presentarse como el número histórico de todos los hallazgos del proyecto ni como la cantidad de vulnerabilidades confirmadas.

## Ejecutar CodeGuardian con la exportación

Abre otra consola situada en **la raíz del checkout de Apache Commons Compress** cuyo contenido fue analizado por SonarQube (debe existir `pom.xml` y `src/main/java`). Utiliza las rutas absolutas reales de tu equipo:

```powershell
$env:CODEGUARDIAN_LLM_PROVIDER = "ollama"
$env:OLLAMA_MODEL = "qwen2.5-coder:3b"
& "C:\ruta\a\CodeGuardian\.venv\Scripts\python.exe" `
  "C:\ruta\a\CodeGuardian\codeguardian-core\agent.py" `
  --sonar-json "C:\ruta\a\CodeGuardian\sonar-issues.json" `
  --project-key codeguardian-commons-compress_pr_12 `
  --preview-output .\codeguardian-results.json `
  --preview-html .\codeguardian-report.html
```

Se obtendrán las propuestas aceptadas por el agente y el HTML de revisión local, si el modelo está disponible y las validaciones pasan. El exportador solo recopila hallazgos; la propuesta de cambio procede del LLM y debe atribuirse por separado. `--sonar-json` **no dispara Jenkins, un nuevo análisis SonarQube ni publicaciones en Bitbucket**. Para acreditar una ejecución integral deben conservarse además el ID/estado del build Jenkins, el `ceTaskId` y estado `SUCCESS` del análisis, el proyecto SonarQube, el SHA del repositorio y los resultados validados por CodeGuardian.

## Comprobación automatizada sin servicios

Desde la raíz de CodeGuardian, usando el entorno Python del proyecto:

```powershell
.\.venv\Scripts\python.exe -m pytest -q codeguardian-core\tests\componente\test_sonar_real_export.py
```

Las pruebas usan un servidor HTTP temporal en `127.0.0.1` y comprueban autenticación, paginación, conservación de originales, filtros, rechazo de respuestas incompletas y compatibilidad con `parse_sonar_issue_payload`. No prueban que se haya realizado un análisis real: **solo las respuestas de la instancia SonarQube y el registro del CI constituyen esa evidencia**.
