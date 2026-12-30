<!-- galivelop-workflow v0.11.0 -->
# Bitácora (traspaso)

> Léela entera al empezar cualquier sesión. Lo que no está subido no existe: commit + push en cada punto estable,
> con esta bitácora actualizada en el mismo commit. El flujo nunca la sobrescribe una vez creada.

## Estado actual

| Campo | Valor |
|---|---|
| **Rama** | `claude/0.2.0-escucha` (sale de `v/0.2.0`, que sale de `main`) |
| **Fase / tarea** | BR-6 (`gvbr listen` y `gvbr coverage`): sin empezar. BR-5 está fusionado en `v/0.2.0` (PR #7, CI en verde); las fugas conocidas del filtro, en `pending.md` |
| **Último punto estable** | `ebffc49`: PR #6 (`v/0.1.0`) fusionado en `main`, con el CI en verde y la etiqueta `v0.1.0` |
| **Siguiente paso** | Empezar BR-6: leer `docs/ddd.md` §3.1 y las invariantes I-5, I-7 e I-8, estimar el presupuesto de compactaciones y partir la tarea por fuentes (git, conversaciones, `gvsd`, documentos del flujo, GitHub). Antes de que entren datos reales, cerrar la fuga de las listas en varias líneas (`API_KEYS=(`, en `pending.md`) |
| **Check** | `bash .claude/gw/scripts/check.sh`: verde |

## Para la próxima publicación

`v/0.2.0`: BR-5 hecho; BR-6 a BR-9, pendientes (`docs/roadmap.md`).

## Hecho (5 últimas)

1. 2026-12-30 — BR-1: repo público y flujo instalado. Decidido por la persona: lo privado va a un repo aparte, sin firmas de
   Claude, licencia doble y ramas de trabajo → versión → `main`.
2. 2026-12-30 — BR-2: DDD aprobado, con nueve decisiones; términos en el glosario y versiones hasta `1.0.0` en el roadmap.
3. 2026-12-30 — BR-3 y BR-4: repo privado de datos y alta en `gvsd`. La persona decide que fusionar en la rama de versión no se
   pregunta si el CI está en verde; ir a `main`, sí.
4. 2026-12-30 — `0.1.0` en `main`, con la retro aprobada y aplicada entera (`docs/records/retro-2026-12-30-0.1.0.md`).
5. 2026-12-30 — BR-5: registro de solo añadir, filtro de secretos y `gvbr forget`. La persona decide cerrar el filtro con una
   última ronda acotada: ante la duda, tapar, y lo demás a pendientes (Q-18).

## Pendiente

Lo pendiente está en el archivo de `pendingFile` (`.claude/gw.json`; por defecto `docs/records/pending.md`): decisiones de la persona que bloquean algo, problemas conocidos, ideas sin planificar. Se añade y se quita allí; `handoff.py move-pending` rehace esta línea y `handoff.py add-pending "texto"` añade sin leer el archivo.

## Comprobar el estado

- Últimos commits: `git fetch origin <rama> && git log --oneline -5 origin/<rama>`.
- El check: `bash .claude/gw/scripts/check.sh`.
- Flujo bien montado: `python3 .claude/gw/scripts/doctor.py`.
- Estado de la bitácora tal como lo recibe una sesión nueva: `python3 .claude/gw/scripts/recover.py --state`.
