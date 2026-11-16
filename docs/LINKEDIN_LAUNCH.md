# CodeGuardian · presentación técnica para LinkedIn

Este texto describe capacidades implementadas y comprobadas con pruebas locales. Antes de afirmar que el producto ha analizado un pull request real de Apache Commons Compress, completa la ejecución externa descrita en [realworld-demo](realworld-demo/README.md) y captura su evidencia.

## Propuesta de publicación

He estado evolucionando **CodeGuardian**, mi proyecto de revisión de código asistida por IA, para llevarlo desde un TFG a una demostración técnica que pueda probarse y entenderse.

El funcionamiento combina varias piezas:

- **SonarQube** detecta incidencias y aporta las referencias al código.
- El **agente CodeGuardian** identifica el contexto y agrupa hallazgos relacionados.
- **OpenAI**, configurable con una API key propia, genera propuestas estructuradas para esos hallazgos.
- El agente comprueba la correspondencia con el código actual, la aplicabilidad del cambio y, cuando procede, su sintaxis o compilación.
- Las propuestas quedan listas para **revisión humana** en Bitbucket, en la extensión de VS Code o en un informe HTML local.
- Jenkins, Prometheus y Grafana permiten orquestar y observar las ejecuciones completas.

La arquitectura conserva un principio fundamental: **una sugerencia de un LLM sigue siendo una propuesta, no una garantía de corrección**. Por eso incluyo comprobaciones y trazabilidad antes de presentarla al desarrollador.

He preparado también un recorrido reproducible utilizando **Apache Commons Compress 1.28.0**, una biblioteca Java real del proyecto Apache, clonada en una copia independiente y con procedencia y commit fijados. La guía contempla tanto la previsualización local a partir de hallazgos exportados como la integración con un pull request en Bitbucket.

El código, la arquitectura y las instrucciones están en: https://github.com/medinafdzz/CodeGuardian

Me interesa especialmente seguir mejorando las garantías de los parches, la evaluación sobre repositorios reales y la experiencia del desarrollador.

#CodeGuardian #OpenAI #SonarQube #CodeQuality #SoftwareEngineering #DevTools

## Imágenes recomendadas para acompañar la publicación

| Captura | Qué debe mostrar | Evidencia |
| --- | --- | --- |
| 1. Arquitectura | Recorrido SonarQube → agente con OpenAI y validación → Bitbucket/IDE → métricas | Diagrama del README |
| 2. Interfaz de producto | Informe `codeguardian-report.html` abierto en navegador | Generación local desde resultados reales |
| 3. Ejemplo de corrección | Código antes/después, problema y solución | Propuesta validada que exista en el resultado exportado |
| 4. Proyecto real | Repositorio Apache Commons Compress, tag y SHA | Guía de preparación reproducible |
| 5. Ejecución completa (cuando se realice) | Jenkins/SonarQube/PR y métricas correlacionadas | Logs, PR y paneles reales; nunca datos simulados presentados como mediciones |

No se han verificado en esta sesión llamadas reales con OpenAI ni una ejecución completa en Jenkins/Bitbucket por ausencia de credenciales y servicios activos. La publicación debe mantener esa distinción.
