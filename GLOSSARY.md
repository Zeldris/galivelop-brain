<!-- galivelop-workflow v0.11.0 -->
# Glosario

Vocabulario de galivelop-brain. Primero van los términos del flujo; el proyecto añade debajo los de su dominio y los
mantiene al día (skill `domain-modeling`). El flujo nunca sobrescribe este archivo una vez creado.

## Términos del flujo

- **Bitácora**: `docs/handoff.md`, el estado del trabajo para la siguiente sesión: rama, tarea en curso, siguiente paso,
  check.
- **Relevo**: una sesión que se acaba y otra que sigue desde la bitácora, sin preguntar por dónde iba.
- **Punto estable**: un estado con el check en verde, con commit y subido.
- **Check**: las órdenes del proyecto que tienen que pasar en cada commit que se sube: `python3 .claude/gw/scripts/config.py validate`, `python3 .claude/gw/scripts/md-links.py`, `python3 .claude/gw/scripts/agent-map.py`, `python3 .claude/gw/scripts/ci-local.py --validate`, `python3 .claude/gw/scripts/tests-after-main.py`, `python3 .claude/gw/scripts/handoff.py preflight`.
- **Commit `WIP:`**: un commit subido con algo a medias o en rojo; la bitácora dice qué falla y por qué.
- **Rama protegida**: `main`, lo publicado; solo recibe trabajo revisado, con confirmación
  de la persona.
- **Marca de revisión**: `docs/records/reviewed.txt`, el archivo versionado con el sha del último commit revisado; los ganchos
  aceptan código hasta él.
- **Contenido frente a código**: el contenido (lo que casa con `content` de `.claude/gw.json`) no necesita revisión
  de código; todo lo demás es código.
- **Encargo a un subagente**: lo que recibe un subagente: objetivo, rutas, restricciones, el check que debe pasar y
  qué tiene que devolver.
- **Retro**: la retrospectiva de la sesión antes de ir a la rama protegida; sus propuestas se presentan a la persona y
  lo que confirme se aplica en la rama.
- **Propuesta (`.gw-new`)**: un archivo del flujo que la actualización no pudo aplicar sin perder cambios locales;
  se fusiona a mano y luego se borra.

## Términos del proyecto

El significado completo de cada uno está en [docs/ddd.md](docs/ddd.md) §2.

- **Señal** (`signal`): algo que pasó en un repo, tal como se recogió. No se modifica.
- **Recuerdo** (`memory`): lo que se saca de una o varias señales, con su origen. Se puede rehacer.
- **Pedido** (`ask`): algo que la persona pidió. No es la Petición de `gvsd`, que va de repo a repo.
- **Decisión** (`decision`), **Idea** (`idea`) y **Preferencia** (`preference`): los otros tipos de recuerdo.
- **Cobertura** (`coverage`): hasta cuándo se ha escuchado cada fuente y qué no se ve.
- **Desvío** (`drift`): algo que no cuadra y se puede enseñar.
- **Corazonada** (`hunch`): lo que el cerebro intuye, con pruebas y confianza.
- **Respuesta** (`verdict`): lo que la persona dice de un desvío o una corazonada.
- **Revisión** (`review`): una pasada por todo el taller, con su informe.
- **Espejo** (`mirror`): conversación sobre cómo trabaja la persona, con ejemplos suyos.
