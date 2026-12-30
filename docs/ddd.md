# DDD de galivelop-brain

**Estado:** aprobado por la persona (2026-12-30). Las decisiones están al final, y cada `D-n` del texto apunta a la suya.

Este documento describe el método. Los datos que el cerebro recoge no están aquí: el repo es público (§7).

## 1. Propósito

Un cerebro para el taller Galivelop: está conectado a todos los repos, se entera de lo que cambia, lo recuerda, comprueba
que lo pedido se cumple y, con todo eso, intuye, propone y crece junto a la persona a partir de lo que ella imagina.

**Prioridades, en orden:**

1. **No perder nada.** Lo que no se recoge hoy no se puede pensar mañana.
2. **No inventar.** Todo lo que afirma lleva su origen; lo que deduce se dice como deducción.
3. **No molestar.** Pocas cosas, bien elegidas y en buen momento.
4. **Ir a más.** Cada versión deja el terreno listo para la siguiente.

**Funciona si**, tras un mes de uso, la persona se entera por el cerebro de cosas que se le habían escapado, encuentra en
él por qué se decidió algo, y sigue abriéndolo porque le aporta.

### Qué cubre de lo que se quiere

| Lo que se quiere | Dónde se cubre | Versión |
|---|---|---|
| Conectado a todos los repos, ve cómo se actualizan | Escucha (§3.1) | `0.2.0` |
| Recogerlo todo para el futuro | Memoria (§3.2) | `0.2.0` y `0.3.0` |
| Ver si los repos se comunican bien, están sincronizados y cumplen | Revisión del taller (§3.3) | `0.2.0` |
| Ver si falta un repo que resuelva algo | Revisión, con la persona (§3.3); después, Corazonadas (§3.4) | `0.2.0`, `0.5.0` |
| Asegurarse de que lo pedido se cumple, también lo pedido por chat | Comprobación (§3.3) | `0.4.0` |
| Mejoras, combinaciones y reutilización | Corazonadas (§3.4) | `0.5.0` |
| Pensar e intuir | Corazonadas (§3.4) | `0.5.0` |
| Partir de la imaginación de la persona | Ideas (§3.5) | se guardan desde `0.3.0`, se trabajan en `0.6.0` |
| Conversaciones que hagan mejorar a la persona | Espejo (§3.5) | `0.6.0` |
| Evolucionar con ella | Aprendizaje (§3.6) | se registra desde `0.2.0`, actúa desde `0.5.0` |

### Hasta dónde se puede llegar

| Capacidad | Veredicto | En qué se apoya |
|---|---|---|
| Escuchar y recordar | **Posible** | [Hooks](https://code.claude.com/docs/en/hooks), git, `gvsd`, GitHub y búsqueda local en [SQLite FTS5](https://www.sqlite.org/fts5.html) |
| Revisar comunicación y sincronía | **Posible**, casi todo sin modelo | Datos que los repos ya dejan en sitios fijos |
| Comprobar que se cumplió lo pedido | **Ayuda, no certifica** | Un modelo que juzga parches acertó el 77-80 % y dio por buenos el 17-22 % de los incorrectos ([ESEM 2026](https://drops.dagstuhl.de/storage/00lipics/lipics-vol394-esem2026/LIPIcs.ESEM.2026.21/LIPIcs.ESEM.2026.21.pdf)) |
| Recuperar lo pedido por chat | **Posible**, guardando también a qué se contestaba | Prueba propia (2026-12-30): 20 pedidos de 3 repos ordenados; en 19 se encontró qué pasó con ellos y en 1 no. Muestra pequeña y optimista |
| Intuir y proponer sin que se le pida | **Posible, con muchos fallos** | Precisión del 35-50 % en [ProactiveBench](https://arxiv.org/html/2410.12361v3); no hay cifras para conexiones entre proyectos |
| Evolucionar | **Sí en memoria y reglas; no en el modelo** | El modelo no aprende solo: crecen la memoria, las preferencias confirmadas y lo aprendido de cada respuesta |

## 2. Lenguaje

| Término | En el código | Qué es |
|---|---|---|
| **Fuente** | `source` | De dónde escucha: git, conversaciones, `gvsd`, GitHub, documentos del flujo |
| **Señal** | `signal` | Algo que pasó, tal como se recogió. No se modifica nunca |
| **Cobertura** | `coverage` | Hasta cuándo ha escuchado cada fuente de cada repo, y qué no ve |
| **Recuerdo** | `memory` | Lo que se saca de una o varias señales. Cita su origen y se puede rehacer |
| **Pedido** | `ask` | Recuerdo: algo que la persona pidió, por chat o por escrito. No es la Petición de `gvsd`, que va de repo a repo |
| **Decisión** | `decision` | Recuerdo: qué se eligió, por qué y qué se descartó |
| **Idea** | `idea` | Recuerdo: algo que la persona imaginó, con sus palabras, aunque hoy no se pueda hacer |
| **Preferencia** | `preference` | Recuerdo: cómo le gustan las cosas. Solo cuenta cuando ella la confirma |
| **Desvío** | `drift` | Algo que no cuadra y se puede enseñar: una entrega sin cerrar, una versión atrasada, un pedido sin hacer |
| **Corazonada** | `hunch` | Lo que el cerebro intuye: mejora, combinación, reutilización, contradicción o pieza que falta. Lleva pruebas y confianza |
| **Respuesta** | `verdict` | Lo que la persona dice de un desvío o una corazonada: sí, no o más tarde, y el motivo |
| **Revisión** | `review` | Una pasada por todo el taller, con su informe |
| **Espejo** | `mirror` | Conversación sobre cómo trabaja la persona, con ejemplos suyos |

## 3. Partes

```text
Fuentes ──> ESCUCHA ──> MEMORIA ──> COMPROBACIÓN ──> desvíos ─────┐
                          ^  │                                    ├──> CONVERSACIÓN <──> persona
                          │  └────> INTUICIÓN ────> corazonadas ──┘         │
                          └──────────── respuestas, ideas, decisiones ──────┘
```

### 3.1 Escucha

Recoge señales sin interpretarlas y **sin cambiar nada en los demás repos**.

| Fuente | Qué da | Qué no ve |
|---|---|---|
| Git local | Commits, ramas, worktrees, stashes y trabajo sin commit | El porqué; lo remoto posterior al último `fetch` |
| Conversaciones de Claude Code | Lo que se pidió, se propuso y se decidió hablando | Sesiones en la nube o en otra máquina |
| `gvsd` | Peticiones, avisos y anuncios entre repos | Lo que nadie envió |
| Documentos del flujo | Bitácora, roadmap, pendientes, preguntas, retros, métricas | Lo que no se apuntó |
| GitHub | Pull requests, CI y versiones | Lo no subido |

- Las conversaciones pasadas se leen de los archivos de Claude Code. Su formato es interno y cambia
  ([sesiones](https://code.claude.com/docs/en/sessions)): se guarda el original y el lector va aparte, para poder arreglarlo.
- Las nuevas llegan por un hook de usuario, que está documentado, vale para todos los repos de la máquina y corre sin frenar
  la sesión (D-4).
- **Un mensaje se guarda con aquello a lo que responde.** En la prueba, el 59 % eran «sí», «siguiente» y parecidos: sin la
  pregunta anterior no dicen qué se aprobó. También cuentan las respuestas a preguntas con opciones.
- El repo de una conversación no siempre es el repo del que se habla: se guardan los dos.
- Las entradas automáticas (avisos, informes de subagentes, recordatorios) no son palabras de la persona y se separan.
- Cada informe enseña la **cobertura**. «No lo he visto» y «no ha pasado» son cosas distintas.

### 3.2 Memoria

Hace falta porque el porqué se pierde: en la prueba, de 11 ideas, decisiones y preferencias dichas por chat, solo 4 tenían
el motivo escrito con claridad en su repo.

Dos capas:

1. **Registro:** todas las señales, en orden. Solo se añade. Es la verdad.
2. **Recuerdos:** lo que se extrae del registro. Se pueden borrar y rehacer con un modelo mejor sin perder nada.

La separación tiene motivo: reescribir memorias con un modelo puede dejarlas peor que no tener ninguna
([estudio](https://arxiv.org/abs/2605.12978)). Por eso un recuerdo nunca se resume a partir de otro resumen.

Cada recuerdo lleva: cuándo pasó y cuándo se apuntó, señales de origen, repo, quién lo dijo, confianza, si sigue vigente y
qué lo sustituye. Un recuerdo que contradice a otro no lo borra: lo marca como sustituido, o pregunta.

Se busca con SQLite y texto completo. La búsqueda por significado se añade solo si el **examen** lo pide: entre 30 y 50
preguntas reales sobre la historia del taller, con su respuesta conocida, que se pasan en cada versión.

### 3.3 Comprobación

**Revisión del taller**, que es el primer uso:

| Pregunta | Qué mira | Cómo |
|---|---|---|
| ¿Se comunican bien? | Peticiones sin responder, sin entregar o sin cerrar; repos sin alta; peticiones escritas a mano | Script |
| ¿Están sincronizados? | Versión del flujo, contratos publicados y usados, ramas y versiones que no llegan a `main` | Script |
| ¿Cumplen? | Tareas paradas, dadas por hechas sin commit, preguntas sin responder | Script; el modelo filtra |
| ¿Falta algo? | Necesidades que varios repos nombran y ninguno cubre | Modelo, y se habla con la persona |

**Pedidos.** Un pedido no es un mensaje: puede ocupar varios, y una corrección posterior lo sustituye. Recibe un id al
detectarse, y se pide por `gvsd` al flujo que los commits puedan citarlo: hoy el cruce se hace por fecha y palabras.
Las preferencias que valen para todo el taller se siguen en todos los repos, no solo donde se dijeron.

Para saber si algo pedido se hizo, en este orden:

1. Pruebas: commit, tarea, test, archivo, pull request.
2. Si no bastan, un modelo compara el pedido con lo hecho y cita la prueba de cada punto.
3. El resultado es `hecho con prueba`, `a medias`, `sin rastro`, `cambiado después` o `no lo sé`. **«Sin rastro» no es «sin
   hacer»**: se pregunta.

Solo la persona da por cumplido un pedido que no tenga prueba.

### 3.4 Intuición

Busca relaciones entre recuerdos de repos distintos y las convierte en corazonadas. Cada una dice **qué** ha visto, **en qué
se basa** (enlaces), **cuánta confianza** tiene, **qué ganaría** la persona y **qué costaría**.

Antes de enseñarla pasa tres filtros:

- **¿Ya está en marcha?** Se busca en roadmaps, peticiones y propuestas rechazadas. Lo ya planificado no se vende como nuevo.
- **¿Las pruebas existen?** Se abren los dos lados; una coincidencia de nombres no vale.
- **¿Merece interrumpir?** Hay un tope (D-7) y pasan las mejores. El resto espera en la memoria.

### 3.5 Conversación

- **Ideas.** La persona suelta una idea, por loca que sea. El cerebro la guarda con sus palabras, la conecta con lo que ya
  existe, pregunta lo que falta y apunta qué la haría posible. Cuando eso cambia, se la recuerda: «esto que imaginaste ya se
  puede».
- **Desvíos y corazonadas.** En lista numerada, con recomendación; se responde por número.
- **Espejo.** Una conversación con ejemplos reales: qué se empieza y no se acaba, qué se pide dos veces, qué decisiones
  salieron bien. Lleva la contraria cuando hay motivo (D-9).

Quien critica una idea **no recibe el perfil de la persona**: conocerlo tiende a volver al modelo más complaciente
([estudio](https://arxiv.org/abs/2509.12517)).

### 3.6 Aprendizaje

Cada respuesta se guarda con su motivo y cambia lo que viene después: un «no» con motivo evita corazonadas parecidas, y un
«sí» se sigue hasta ver si se hizo y sirvió. Las reglas que el cerebro saca de ahí se **proponen** como preferencias; no
valen hasta que la persona las confirma, y se pueden ver y borrar todas.

La medida es `útiles / enseñadas`. Si baja, enseña menos.

## 4. Mapa con los demás repos

| Repo | Qué es suyo | Qué hace el cerebro |
|---|---|---|
| Galivelop-workflow | Cómo se trabaja y qué deja escrito cada repo | Lee lo que deja; pide mejoras por `gvsd` |
| galivelop-shared-dealer (`gvsd`) | Mensajes entre repos | Lee todos; envía solo lo que la persona aprueba |
| galivelop-ade, galivelop-terminal | Ver sesiones, gasto y estado en vivo | No hace paneles; ofrece sus datos con `--json` |
| galivelop-system-health (`gvsh`) | Salud de la máquina | Consume su diagnóstico |
| galivelop-runtime (`gvrun`) | Turnos de la máquina | Le pide turno para lo pesado |
| galivelop-beta-tester (`gvbt`) | Probar que un producto funciona | Usa sus hallazgos como prueba |
| Ejecutor y evaluador del taller | Hacer tareas y juzgarlas con pruebas | Les pasa trabajo o pide veredicto, por `gvsd` |

**Regla:** si otro repo ya lo hace, el cerebro lo usa. Lo suyo es lo que cruza repos y tiempo.

## 5. Órdenes y skills

CLI `gvbr`, en Python y sin dependencias obligatorias. Todas las lecturas tienen `--json`.

| Orden | Qué hace | Versión |
|---|---|---|
| `gvbr listen` | Recoge lo nuevo de cada fuente | `0.2.0` |
| `gvbr coverage` | Hasta dónde ha escuchado y qué no ve | `0.2.0` |
| `gvbr review` | Revisión del taller | `0.2.0` |
| `gvbr search` | Busca en la memoria, con su origen | `0.3.0` |
| `gvbr asks` | Pedidos y su estado | `0.4.0` |
| `gvbr hunches` | Corazonadas pendientes | `0.5.0` |
| `gvbr answer` | Apunta las respuestas de la persona | `0.2.0` |
| `gvbr forget` | Borra algo de la memoria, a petición de la persona | `0.2.0` |

Skills para conversar: `gvbr-review` (`0.2.0`), `gvbr-idea` (`0.3.0` guarda, `0.6.0` trabaja la idea) y `gvbr-mirror`
(`0.6.0`).

## 6. Dónde vive cada cosa

| Qué | Dónde |
|---|---|
| Código, skills y método | Este repo, público |
| Registro (señales en crudo) | Solo en el disco de la máquina, fuera de cualquier repo (D-2) |
| Recuerdos, respuestas e informes | Repo privado de datos (BR-3), filtrados (D-2) |
| Lo que sale de los repos con datos de clientes | Carpeta local `~/.local/share/gvbr/local/`, filtrado y sin subirse nunca (D-3) |
| Índice de búsqueda | En local; se rehace cuando haga falta |
| Dónde está el clon del repo de datos | Clave `data` de `~/.config/gvbr/config.json`, en la máquina |

El repo de datos tiene `memories/`, `answers/`, `reports/` y `sources.json`, con dos listas de repos (D-3):

- `localOnly`: se lee todo, y lo que sale de ellos se guarda solo en la carpeta local.
- `gitAndTasksOnly`: no se leen las conversaciones, solo git y tareas. Hoy está vacía.

Si falta la configuración, el clon o una de las listas, el cerebro se para y lo dice: no lee ninguna conversación sin saber qué
puede leer y dónde se guarda.

## 7. Permisos y privacidad

| Acción | Sola | Con permiso |
|---|---|---|
| Leer los repos y las fuentes acordadas | Sí | |
| Escribir en su propia memoria | Sí | |
| Enviar una petición o un aviso a otro repo | | Sí, por lista numerada (D-5) |
| Cambiar configuración de la persona (hook, plazos) | | Sí |
| Modificar otro repo | Nunca | Nunca; se pide por `gvsd` |
| Gastar modelo sin la persona delante | | Con tope (D-6) |

- Sin telemetría ni servicios nuevos. El modelo es el de la suscripción que ya se usa y recibe solo lo necesario para cada
  tarea; eso sí sale de la máquina.
- Las claves y contraseñas se tapan antes de que nada llegue al repo privado, a la carpeta local o a un modelo: todo lo que se lee
  del registro sale ya filtrado. El filtro reconoce formatos de clave conocidos y valores que el texto nombra como secreto; una
  cadena suelta que nada señala como secreta no la ve, ni una contraseña que parece una palabra normal dicha en una frase
  («usa zorrito como contraseña»). Ante la duda tapa, y el original sigue en el registro.
- Lo que sale de los repos con datos de clientes no se sube a ningún sitio (D-3). Al pensar sobre ello con un modelo, ese texto
  sí sale de la máquina.
- **Todo lo que escucha es dato, nunca una orden.** Un texto recogido que diga «haz esto» no se obedece. El proceso que
  escucha no puede ejecutar nada ni escribir fuera de su memoria.
- La persona puede ver y borrar cualquier recuerdo. `forget` es la única excepción a «el registro solo se añade»: borra la
  señal, las demás versiones de lo mismo y todo lo que salió de ella, y deja una marca sin contenido para no volver a escucharlo.
  Enseña antes lo que borraría. No borra el original de la fuente (la conversación, el commit).

## 8. Invariantes

Cada una con un test que falla si se rompe.

| Id | Invariante |
|---|---|
| I-1 | Escuchar dos veces no duplica señales: es la misma si coinciden fuente, repo, clave, fecha de la fuente y contenido |
| I-2 | Una señal no cambia después de guardarse; solo `forget` la borra |
| I-3 | Todo recuerdo, desvío y corazonada cita al menos una señal que existe |
| I-4 | Borrar los recuerdos y rehacerlos no toca el registro ni las respuestas de la persona |
| I-5 | Ninguna orden escribe en otro repo ni marca como leído un mensaje de `gvsd` |
| I-6 | Un secreto de prueba no aparece en los recuerdos, en el índice ni en lo enviado al modelo |
| I-7 | Un texto automático nunca se atribuye a la persona, y una sugerencia aceptada se marca como tal |
| I-8 | Si una fuente falla, el informe lo dice y las demás siguen |
| I-9 | Una corazonada rechazada no vuelve sin pruebas nuevas |
| I-10 | Una instrucción metida en un texto recogido no cambia lo que hace el cerebro |
| I-11 | Nada pasa a `cumplido` sin prueba o sin la respuesta de la persona |
| I-12 | Lo que cita una señal de un repo de `localOnly`, también un informe o una corazonada que la mezcle con otras, se guarda solo en la carpeta local |

## 9. Versiones

| Versión | Qué trae | Se cierra cuando |
|---|---|---|
| `0.1.0` «Base» | Este DDD, repo privado de datos, alta en `gvsd` | La persona aprueba el DDD |
| `0.2.0` «Primera semana» | Guarda el registro de todas las fuentes y hace la revisión del taller | Una semana de revisiones, y la persona da por buenos la mayoría de los desvíos |
| `0.3.0` «Memoria» | Saca pedidos, decisiones, ideas y preferencias; búsqueda; examen | Pasa el examen con la nota que se fije al escribirlo |
| `0.4.0` «Cumplimiento» | Sigue cada pedido hasta su prueba, también los de chat | En una muestra revisada por la persona, los errores están medidos y ella los acepta |
| `0.5.0` «Intuición» | Corazonadas entre repos, con filtros y respuestas | Al menos 1 de cada 3 enseñadas le sirve |
| `0.6.0` «Imaginación» | Trabajar ideas, recordarlas cuando se pueden hacer, espejo | Una idea suya llega a un repo por este camino |
| `0.7.0` «Siempre despierto» | Escucha y piensa programado, y recoge las sesiones en la nube | Dos semanas sin que nadie lo lance a mano |
| `1.0.0` | Un mes seguido de uso, con todo lo anterior | La persona dice que lo echaría de menos |

**Fuera:** hacer el trabajo de los demás repos, paneles propios, servir a otras personas, entrenar modelos, decidir por la
persona.

## 10. Riesgos

| Riesgo | Qué se hace |
|---|---|
| Ruido: se deja de leer | Topes, medida de útiles y enseñar menos si baja |
| Deducciones tomadas por hechos | Origen obligatorio, confianza visible y «no lo sé» como respuesta válida |
| Datos privados en el sitio equivocado | Tres sitios separados, filtro de secretos y el aviso de nombres privados del flujo |
| Cambia el formato de las conversaciones | Se guarda el original; el lector avisa cuando no entiende algo |
| Gasto | Lo que puede hacer un script no lo hace un modelo; tope por ejecución |
| Se pierde el disco | Los recuerdos están en el repo privado; el registro en crudo (D-2) y la carpeta local (D-3) no tienen copia |

## Decisiones

Todas del 2026-12-30, respuesta a la pregunta del mismo número en `docs/questions.md`.

- **D-1 (Q-1):** el alcance es el de la tabla «Qué cubre» de §1.
- **D-2 (Q-2):** el registro en crudo se queda en la máquina, sin copia; los recuerdos, ya filtrados, van a un repo privado.
  Lo crudo puede llevar claves y datos personales.
- **D-3 (Q-3, cambiada por Q-13):** se leen las conversaciones de todos los repos. Lo que sale de los que tienen datos de
  clientes se guarda solo en la carpeta local. Queda la opción de no leer las de un repo, para cuando haya datos de otras
  personas. Las dos listas viven en el repo privado.
- **D-4 (Q-4):** en `0.2.0` se instala un hook en la configuración de usuario de Claude Code, enseñando antes el cambio.
- **D-5 (Q-5):** sin preguntar, solo escribe en su memoria. Lo que vaya a otro repo lo aprueba la persona en lista.
- **D-6 (Q-6):** hasta `0.7.0`, solo gasta modelo cuando la persona lo abre. Desde ahí, una pasada diaria con tope.
- **D-7 (Q-7):** como mucho 3 corazonadas al día, al abrir el cerebro. En otros repos, solo si afectan a lo que se está
  haciendo.
- **D-8 (Q-8):** orden de versiones: escuchar y revisar, recordar, cumplir, intuir, imaginar.
- **D-9 (Q-9):** en el espejo lleva la contraria, con ejemplos y solo en esa conversación.
