<!-- galivelop-workflow v0.11.0 -->
# Bitácora (traspaso)

> Léela entera al empezar cualquier sesión. Lo que no está subido no existe: commit + push en cada punto estable,
> con esta bitácora actualizada en el mismo commit. El flujo nunca la sobrescribe una vez creada.

## Estado actual

| Campo | Valor |
|---|---|
| **Rama** | `claude/0.2.0-registro` (sale de `v/0.2.0`, que sale de `main`) |
| **Fase / tarea** | BR-5: escrito y subido (`2e1f477`, CI en verde), pero su revisión da «no publicar»: 8 graves y 14 medios. Se arreglan ahora, con dos subagentes: el filtro (`redact.py`) y el registro (`registry.py`, `cli.py`). Decidido: id de señal aleatorio; una señal es la misma si coinciden fuente, repo, clave, fecha y contenido; el filtro tapa lo que tenga pinta de clave cerca de un nombre secreto. Los leves, en pendientes. Presupuesto de compactaciones: 1 |
| **Último punto estable** | `ebffc49`: PR #6 (`v/0.1.0`) fusionado en `main`, con el CI en verde y la etiqueta `v0.1.0` |
| **Siguiente paso** | Cerrar los arreglos de la revisión de BR-5 (commit con `Findings: 23`), revisar solo ese diff y PR a `v/0.2.0`. No fusionar antes: hay fugas del filtro y un fallo de bloqueo que puede corromper la base. Después, BR-6 |
| **Check** | `bash .claude/gw/scripts/check.sh`: verde |

## Para la próxima publicación

`v/0.2.0`: BR-5 a BR-9, todas pendientes (`docs/roadmap.md`).

## Hecho (5 últimas)

1. 2026-12-30 — BR-1: repo público y flujo instalado. Decidido por la persona: lo privado va a un repo aparte, sin firmas de
   Claude, licencia doble y ramas de trabajo → versión → `main`.
2. 2026-12-30 — BR-2: DDD aprobado, con nueve decisiones; términos en el glosario y versiones hasta `1.0.0` en el roadmap.
3. 2026-12-30 — BR-3 y BR-4: repo privado de datos y alta en `gvsd`. La persona decide que fusionar en la rama de versión no se
   pregunta si el CI está en verde; ir a `main`, sí.
4. 2026-12-30 — `0.1.0` en `main`, con la retro aprobada y aplicada entera (`docs/records/retro-2026-12-30-0.1.0.md`).

## Pendiente

Lo pendiente está en el archivo de `pendingFile` (`.claude/gw.json`; por defecto `docs/records/pending.md`): decisiones de la persona que bloquean algo, problemas conocidos, ideas sin planificar. Se añade y se quita allí; `handoff.py move-pending` rehace esta línea y `handoff.py add-pending "texto"` añade sin leer el archivo.

## Comprobar el estado

- Últimos commits: `git fetch origin <rama> && git log --oneline -5 origin/<rama>`.
- El check: `bash .claude/gw/scripts/check.sh`.
- Flujo bien montado: `python3 .claude/gw/scripts/doctor.py`.
- Estado de la bitácora tal como lo recibe una sesión nueva: `python3 .claude/gw/scripts/recover.py --state`.
