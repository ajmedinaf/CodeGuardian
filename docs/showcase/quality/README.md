# CodeGuardian - resultados ejecutados

> Prueba determinista sobre código de producción, sin inferencia de IA ni servicios externos.

**Resultado: 9/9 comprobaciones superadas.**

| Caso | Verificación | Resultado | Evidencia observada |
| --- | --- | --- | --- |
| S01 | Applicable replacement is accepted | PASS | accepted |
| S02 | Stale source line is rejected | PASS | original_code does not match the current file content in the expected line range |
| S03 | Python syntax error is rejected | PASS | python syntax validation failed: '(' was never closed (<unknown>, line 2) |
| S04 | No-op suggestion is discarded | PASS | retained=0, discarded=1 |
| S05 | Wildcard import is rejected before applying | PASS | wildcard python import is not allowed: from math import * |
| S06 | Repository escape is blocked | PASS | File path escapes the repository: ../out-of-root.py |
| S07 | Developer accepts validated replacement | PASS | applied |
| S08 | Undo restores original bytes | PASS | restored=1, sha256_matches=True |
| S09 | Cache avoids a repeated model invocation | PASS | stub_calls=1, first_misses=1, second_hits=1 |

## Caché

Se ejercitó la **implementación real de caché** pero con proveedor simulado (stub determinista, sin IA real). Los tokens son valores de prueba, no una medición facturable.

- Invocaciones al proveedor simulado: 1.
- Primera ejecución: 1 miss(es).
- Segunda ejecución: 1 hit(s).

## Reproducibilidad

```powershell
.\.venv\Scripts\python.exe scripts\showcase_verify.py
```

Commit analizado: `15cd60ce3c5775d752cfe64088e4a91b99714f69`.

Los resultados no afirman precisión semántica ni rendimiento real de un LLM.
