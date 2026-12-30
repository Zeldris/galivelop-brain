<!-- galivelop-workflow v0.11.0 -->
# Bitácora (traspaso)

> Léela entera al empezar cualquier sesión. Lo que no está subido no existe: commit + push en cada punto estable,
> con esta bitácora actualizada en el mismo commit. El flujo nunca la sobrescribe una vez creada.

## Estado actual

| Campo | Valor |
|---|---|
| **Rama** | `claude/0.1.0-ddd` (sale de `v/0.1.0`) |
| **Fase / tarea** | BR-2: DDD, sin borrador todavía. La persona quiere que la primera semana sea una **revisión del taller**: si los repos se comunican bien, si están sincronizados, si cumplen lo que piden y si falta algún repo |
| **Último punto estable** | `92fff1f`: PR #1 (BR-1) fusionado en `v/0.1.0`, con el CI en verde |
| **Siguiente paso** | Leer los informes de `.git/gw/BR-2/` (solo en local: productos, generadores y señales; el que falte se repite con un subagente), escribir el borrador de `docs/ddd.md` con la forma del de `galivelop-system-health` y pasar a la persona las preguntas numeradas |
| **Check** | `python3 .claude/gw/scripts/config.py validate`, `python3 .claude/gw/scripts/md-links.py`, `python3 .claude/gw/scripts/agent-map.py`, `python3 .claude/gw/scripts/ci-local.py --validate`, `python3 .claude/gw/scripts/tests-after-main.py`, `python3 .claude/gw/scripts/handoff.py preflight`: verde |

## Para la próxima publicación

`v/0.1.0`: espera a cerrar BR-2, BR-3 y BR-4.

## Hecho (5 últimas)

1. 2026-12-30 — BR-1: repo público y flujo instalado. Decidido por la persona: lo privado va a un repo aparte, sin firmas de
   Claude, licencia doble y ramas de trabajo → versión → `main`.

## Pendiente

Lo pendiente está en el archivo de `pendingFile` (`.claude/gw.json`; por defecto `docs/records/pending.md`): decisiones de la persona que bloquean algo, problemas conocidos, ideas sin planificar. Se añade y se quita allí; `handoff.py move-pending` rehace esta línea y `handoff.py add-pending "texto"` añade sin leer el archivo.

## Comprobar el estado

- Últimos commits: `git fetch origin <rama> && git log --oneline -5 origin/<rama>`.
- El check: `python3 .claude/gw/scripts/config.py validate`, `python3 .claude/gw/scripts/md-links.py`, `python3 .claude/gw/scripts/agent-map.py`, `python3 .claude/gw/scripts/ci-local.py --validate`, `python3 .claude/gw/scripts/tests-after-main.py`, `python3 .claude/gw/scripts/handoff.py preflight`.
- Flujo bien montado: `python3 .claude/gw/scripts/doctor.py`.
- Estado de la bitácora tal como lo recibe una sesión nueva: `python3 .claude/gw/scripts/recover.py --state`.
