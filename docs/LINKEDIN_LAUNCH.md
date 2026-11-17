# CodeGuardian · publicación para LinkedIn

> **Estado:** borrador listo para publicar **cuando** se suba la rama `feature`
> y se revise la información de este dossier. El material audiovisual se ha
> generado con código y datos de pruebas; no se afirman resultados de CI externos.

## Actualización de validación funcional (17/11/2026)

El sistema ya selecciona **398 incidencias Java auténticas** de SonarQube y
permite revisarlas progresivamente, guardar checkpoints y verificar cada parche
por separado. En Jenkins **#7 UNSTABLE** se intentaron 35, completaron 28
análisis y se aceptaron 6 propuestas; 4 compilaron, 2 no.

La revisión posterior con JUnit fue esencial: **3 parches compilables fallaron
tests existentes** y el cuarto no contaba con una clase de test correspondiente.
En el código Apache restaurado, **93/93 tests del baseline pasaron**. Por tanto,
no es correcto comunicar estas propuestas como correcciones funcionales
verificadas ni decir que se han solucionado las 398 incidencias. La evidencia
reproducible se conserva en el
[paper del build #7](realworld-demo/local-e2e/CodeGuardian_IEEE_Analisis_Multiple_Jenkins_SonarQube_7.pdf)
y los [registros y pruebas posteriores](realworld-demo/local-e2e/README.md).

Esta prueba muestra una capacidad valiosa de CodeGuardian: **detectar
automáticamente cuándo una corrección generada por IA compila pero provoca
regresiones funcionales**. Para una publicación pública, priorizar este
resultado verificable frente a cifras de parches supuestamente resueltos.

## Actualización: ensayo real de Jenkins y SonarQube (16/11/2026)

Después del primer Showcase he ejecutado el flujo completo sobre una
biblioteca Java real, Apache Commons Compress 1.28.0:

- **Jenkins build #5: SUCCESS**, con checkout del commit original, Maven y
  SonarScanner en una instancia local de SonarQube.
- **501 issues reales detectados por SonarQube**, de los cuales 398 están
  en código Java de producción.
- Seleccioné de forma explícita **uno** de esos 398 para una revisión
  acotada con Qwen2.5-Coder 3B, evitando afirmar que el modelo analizó
  todos los hallazgos.
- La IA propuso sustituir una comparación por resta por **Integer.compare**
  en ClassBands.java (regla Sonar java:S9354); CodeGuardian verificó el
  código original y aceptó la propuesta.
- **El parche compiló correctamente con Maven test-compile** y después
  se deshizo con restauración exacta comprobada por SHA-256.

Lo interesante de esta prueba no es la cantidad de cambios, sino que cada
paso puede auditarse: issue SonarQube original, prompt al modelo,
respuesta estructurada, diff, verificación de CodeGuardian, compilación
y estado del pipeline.

El [paper IEEE real](realworld-demo/local-e2e/CodeGuardian_IEEE_Analisis_Real_Jenkins_SonarQube.pdf)
y sus [evidencias completas](realworld-demo/local-e2e/README.md) documentan
qué está probado y qué sigue necesitando revisión humana.

## Publicación principal · versión propuesta

He estado evolucionando **CodeGuardian**, un proyecto que nació de mi Trabajo
Fin de Grado, con una pregunta en mente:

**¿Cómo conseguir que una IA no solo sugiera cambios de código, sino que
podamos comprobar lo que propone antes de confiar en ello?**

El enfoque es combinar análisis estático, contexto del código y modelos de IA
con validaciones independientes. El LLM forma parte del propio agente:
CodeGuardian prepara el contexto, solicita una propuesta estructurada,
comprueba su aplicabilidad y deja la decisión final en manos del desarrollador.

Para enseñar su funcionamiento he preparado un **Technical Showcase
reproducible**, con evidencia que se puede inspeccionar:

- **9/9 comprobaciones locales superadas** sobre el motor: rechazo de parches
  obsoletos o sintácticamente incorrectos, validación de imports, rutas seguras,
  aplicación y restauración exacta del archivo.
- **4/4 escenarios de validación sobre Apache Commons Compress 1.28.0**,
  una biblioteca Java real, con el commit original verificado y el código fuente
  intacto. Son escenarios controlados sobre código externo, no hallazgos
  inventados de SonarQube.
- Dos proveedores de IA configurables: **OpenAI u Ollama local**. El sistema
  mantiene cachés separadas y exige salidas estructuradas.
- Una **inferencia real sin API de pago** con Qwen2.5-Coder 3B: analicé
  un fragmento de Java del proyecto Apache y obtuve una respuesta estructurada
  válida en **4,273 s** (443 tokens procesados según Ollama). En esta
  ejecución el modelo no encontró cambios justificables y respondió
  `issues=[]`; no presento correcciones manuales como generadas por la IA.
- Una **segunda prueba con un diagnóstico controlado**, redactado
  manualmente sobre el mismo código Java, obtuvo una propuesta realmente
  generada por Qwen2.5-Coder 3B. CodeGuardian validó su correspondencia con
  el código fuente (**1/1 propuesta aplicable**). El modelo tardó **14,290 s**
  y procesó **746 tokens**. No fue un hallazgo de SonarQube y una validación
  de aplicabilidad no equivale a compilación ni a mejora funcional demostrada.
- Un **informe HTML**, una arquitectura interactiva y herramientas de
  revisión/undo para comprender qué se acepta, qué se rechaza y por qué.

Una conclusión que me llevo del proyecto: **el valor de integrar IA en
ingeniería de software no reside únicamente en generar más código, sino en
hacer sus propuestas trazables, verificables y revisables**.

He dejado la arquitectura, los casos de prueba, los resultados y la demo
reproducible en el repositorio:

https://github.com/medinafdzz/CodeGuardian

En el carrusel enseño el recorrido completo desde el contexto de código hasta
las validaciones y la revisión humana.

#SoftwareEngineering #CodeQuality #ArtificialIntelligence #DevTools
#SonarQube #OpenSource

## Publicación secundaria · vídeo

**CodeGuardian en 36 segundos:** el modelo propone, el agente valida y la
persona decide.

He condensado el flujo en una demostración visual: arquitectura del agente,
controles de seguridad del parche, ejemplo antes/después y una prueba
determinista de la caché.

Detrás del vídeo hay un repositorio, un script reproducible y datos auditables.
Los ejemplos controlados se identifican como tales; no representan un pipeline
de producción ni resultados de precisión de un modelo.

Proyecto y documentación: https://github.com/medinafdzz/CodeGuardian

#CodeGuardian #SoftwareEngineering #DeveloperTools

## Materiales listos

| Entregable | Ruta |
| --- | --- |
| Carrusel PDF (8 páginas, 4:5) | `docs/showcase/media/CodeGuardian_LinkedIn_Carousel.pdf` |
| Film subtitulado (36 s, 1280 × 720, H.264/AAC) | `docs/showcase/media/CodeGuardian_Technical_Showcase_36s.mp4` |
| Paquete completo de demostración (ZIP) | `docs/showcase/media/CodeGuardian_Technical_Showcase_Kit.zip` |
| Landing interactiva | `showcase/index.html` |
| Capturas originales | `docs/showcase/screenshots/` |
| Verificación determinista | `docs/showcase/quality/report.json` |
| Ensayo sobre Apache Commons Compress | `docs/showcase/evidence/demo-summary.json` |
| Reproducción y límites | `docs/showcase/README.md` |
| Manifiesto SHA-256 de entregables | `docs/showcase/manifest.json` |

## Qué no debe afirmarse

No atribuir a SonarQube, OpenAI ni Ollama los cuatro escenarios de corrección
del repositorio Apache: fueron **construidos manualmente para demostrar el
validador**. La primera inferencia independiente de Ollama devolvió
`issues=[]`. Una **segunda** petición partió de un diagnóstico humano
controlado y sí produjo una propuesta generada por el modelo; diferenciar
ambos ensayos y su procedencia es obligatorio.
El caché se comprobó con un proveedor simulado. No declarar
compilación Maven, comentarios reales de Bitbucket, Jenkins E2E ni mejoras
de rendimiento del modelo si no se dispone de una ejecución registrada.

Si se realiza posteriormente una llamada al modelo local y se conserva su
evidencia, puede mencionarse únicamente el resultado específico observado,
sin extrapolar una evaluación de precisión global.
