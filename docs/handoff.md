<!-- galivelop-workflow v0.11.0 -->
# Bitácora (traspaso)

> Léela entera al empezar cualquier sesión. Lo que no está subido no existe: commit + push en cada punto estable,
> con esta bitácora actualizada en el mismo commit. El flujo nunca la sobrescribe una vez creada.

## Estado actual

| Campo | Valor |
|---|---|
| **Rama** | `claude/0.1.0-cierre` (sale de `v/0.1.0`) |
| **Fase / tarea** | Tareas de `0.1.0` cerradas; D-3 cambiada (todo se lee; lo de clientes, solo en local). BR-3 y BR-4: repo privado de datos creado y alta en `gvsd` como `brain`, suscrito a `gw` y `shared-dealer` |
| **Último punto estable** | `f2a5a2a`: PR #4 (cambio de D-3) fusionado en `v/0.1.0`, con el CI en verde |
| **Siguiente paso** | Fases 1 y 2 hechas. La persona decide la retro (`docs/records/retro-2026-12-30-0.1.0.md`) y si se va a `main`: Q-14 a Q-17. Después: aplicar lo aprobado, escribir el **Estado** de la retro, `reviewed.sh`, PR de esta rama a `v/0.1.0` y PR de `v/0.1.0` a `main` (descripción en `.git/pr-0.1.0.md`, solo local). Presupuesto de compactaciones: 0 |
| **Check** | `python3 .claude/gw/scripts/config.py validate`, `python3 .claude/gw/scripts/md-links.py`, `python3 .claude/gw/scripts/agent-map.py`, `python3 .claude/gw/scripts/ci-local.py --validate`, `python3 .claude/gw/scripts/tests-after-main.py`, `python3 .claude/gw/scripts/handoff.py preflight`: verde |

## Para la próxima publicación

`v/0.1.0`: tareas cerradas y código revisado; faltan la decisión de la retro, la marca de revisión y el PR a `main`.

## Hecho (5 últimas)

1. 2026-12-30 — BR-1: repo público y flujo instalado. Decidido por la persona: lo privado va a un repo aparte, sin firmas de
   Claude, licencia doble y ramas de trabajo → versión → `main`.
2. 2026-12-30 — BR-2: DDD aprobado, con nueve decisiones; términos en el glosario y versiones hasta `1.0.0` en el roadmap.
3. 2026-12-30 — BR-3 y BR-4: repo privado de datos y alta en `gvsd`. La persona decide que fusionar en la rama de versión no se
   pregunta si el CI está en verde; ir a `main`, sí.

## Pendiente

Lo pendiente está en el archivo de `pendingFile` (`.claude/gw.json`; por defecto `docs/records/pending.md`): decisiones de la persona que bloquean algo, problemas conocidos, ideas sin planificar. Se añade y se quita allí; `handoff.py move-pending` rehace esta línea y `handoff.py add-pending "texto"` añade sin leer el archivo.

## Comprobar el estado

- Últimos commits: `git fetch origin <rama> && git log --oneline -5 origin/<rama>`.
- El check: `python3 .claude/gw/scripts/config.py validate`, `python3 .claude/gw/scripts/md-links.py`, `python3 .claude/gw/scripts/agent-map.py`, `python3 .claude/gw/scripts/ci-local.py --validate`, `python3 .claude/gw/scripts/tests-after-main.py`, `python3 .claude/gw/scripts/handoff.py preflight`.
- Flujo bien montado: `python3 .claude/gw/scripts/doctor.py`.
- Estado de la bitácora tal como lo recibe una sesión nueva: `python3 .claude/gw/scripts/recover.py --state`.
