# Roadmap: versiones de galivelop-brain

Cada versión se trabaja en su rama `v/<x.y.z>`: rama de trabajo → PR → rama de versión → PR → `main`. Al entrar en `main`
lleva la etiqueta `vX.Y.Z`.

Un id `BR-<n>` nunca se reutiliza. Estados: `pendiente`, `en curso` y `hecho (fecha)`; una tarea se cierra con
`python3 .claude/gw/scripts/roadmap.py done <id>`.

## `0.1.0` «Base»

| Id | Tarea | Estado |
|---|---|---|
| BR-1 | Repo público, Galivelop-workflow 0.11.0, licencias y flujo de ramas | hecho (2026-12-30) |
| BR-2 | DDD con la persona (`docs/ddd.md`): qué escucha, qué propone, cómo conversa, y el reparto en versiones | en curso |
| BR-3 | Repo privado para los datos: qué va en él y cómo lo lee el cerebro | pendiente |
| BR-4 | Alta del repo en `gvsd` y a qué anuncios se suscribe | pendiente |

Las versiones siguientes salen de BR-2.
