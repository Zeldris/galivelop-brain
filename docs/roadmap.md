# Roadmap: versiones de galivelop-brain

Cada versión se trabaja en su rama `v/<x.y.z>`: rama de trabajo → PR → rama de versión → PR → `main`. Al entrar en `main`
lleva la etiqueta `vX.Y.Z`.

Un id `BR-<n>` nunca se reutiliza. Estados: `pendiente`, `en curso` y `hecho (fecha)`; una tarea se cierra con
`python3 .claude/gw/scripts/roadmap.py done <id>`.

## `0.1.0` «Base»

| Id | Tarea | Estado |
|---|---|---|
| BR-1 | Repo público, Galivelop-workflow 0.11.0, licencias y flujo de ramas | hecho (2026-12-30) |
| BR-2 | DDD con la persona (`docs/ddd.md`): qué escucha, qué propone, cómo conversa, y el reparto en versiones | hecho (2026-12-30) |
| BR-3 | Repo privado para los datos: qué va en él y cómo lo lee el cerebro | hecho (2026-12-30) |
| BR-4 | Alta del repo en `gvsd` y a qué anuncios se suscribe | hecho (2026-12-30) |

Las versiones siguientes salen de [ddd.md](ddd.md) §9, donde está cuándo se cierra cada una.

## `0.2.0` «Primera semana»

| Id | Tarea | Estado |
|---|---|---|
| BR-5 | Registro de solo añadir, filtro de secretos y `gvbr forget` (I-1, I-2, I-6) | hecho (2026-12-30) |
| BR-6 | `gvbr listen` y `gvbr coverage`: git, conversaciones, `gvsd`, documentos del flujo y GitHub (I-5, I-7, I-8) | pendiente |
| BR-7 | Hook de usuario para las sesiones nuevas, enseñado antes a la persona (D-4) | pendiente |
| BR-8 | `gvbr review`: comunicación, sincronía y cumplimiento con scripts; `gvbr answer` (I-12) | pendiente |
| BR-9 | Skill `gvbr-review`: conversar el informe y buscar si falta algún repo | pendiente |

## `0.3.0` «Memoria»

| Id | Tarea | Estado |
|---|---|---|
| BR-10 | Sacar pedidos, decisiones, ideas y preferencias, con su origen (I-3, I-4, I-10, I-12) | pendiente |
| BR-11 | `gvbr search` y el examen de 30 a 50 preguntas | pendiente |
| BR-12 | Skill `gvbr-idea`: guardar una idea con las palabras de la persona | pendiente |

## `0.4.0` «Cumplimiento»

| Id | Tarea | Estado |
|---|---|---|
| BR-13 | `gvbr asks`: cada pedido hasta su prueba (I-11), con una muestra revisada por la persona | pendiente |

## `0.5.0` «Intuición»

| Id | Tarea | Estado |
|---|---|---|
| BR-14 | `gvbr hunches`: corazonadas con pruebas, filtros y respuestas (I-9) | pendiente |

## `0.6.0` «Imaginación»

| Id | Tarea | Estado |
|---|---|---|
| BR-15 | Trabajar ideas y recordarlas cuando se pueden hacer | pendiente |
| BR-16 | Skill `gvbr-mirror`: el espejo (D-9) | pendiente |

## `0.7.0` «Siempre despierto»

| Id | Tarea | Estado |
|---|---|---|
| BR-17 | Escucha y pasada diaria programadas, con tope (D-6) | pendiente |
| BR-18 | Sesiones en la nube | pendiente |

## `1.0.0` «El cerebro»

| Id | Tarea | Estado |
|---|---|---|
| BR-19 | Un mes seguido de uso y lo que salga de él | pendiente |
