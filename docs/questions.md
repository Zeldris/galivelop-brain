# Questions

Questions for the user, one entry each; `python3 .claude/gw/scripts/questions.py` reads and rewrites this
file (format: header of scripts/questions.py). Answer by number: `questions.py answer "5. a, 6. ok"`.

## Q-1
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿El alcance de docs/ddd.md §1 (la tabla «Qué cubre») recoge todo lo que tienes en mente?
- Recommendation: Sí
- Answer: ok
- Answered: 2026-12-30

## Q-2
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Dónde se guarda la memoria?
- Recommendation: En crudo solo en esta máquina; lo ya filtrado, en un repo privado
- Answer: ok
- Answered: 2026-12-30

## Q-3
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿De qué repos se leen las conversaciones?
- Recommendation: De todos menos los que tienen datos de clientes; de esos, solo git y tareas
- Answer: ok
- Answered: 2026-12-30

## Q-4
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Se instala un hook en la configuración de usuario de Claude Code, para escuchar todas las sesiones de la máquina?
- Recommendation: Sí, en 0.2.0 y enseñando antes el cambio
- Answer: ok
- Answered: 2026-12-30

## Q-5
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Qué puede hacer sin preguntar?
- Recommendation: Solo escribe en su memoria; lo que vaya a otro repo lo apruebas en lista
- Answer: ok
- Answered: 2026-12-30

## Q-6
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Cuándo puede gastar modelo por su cuenta?
- Recommendation: Hasta 0.7.0, solo cuando lo abres; luego, una pasada diaria con tope
- Answer: ok
- Answered: 2026-12-30

## Q-7
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Cuántas corazonadas y dónde?
- Recommendation: Como mucho 3 al día, al abrir el cerebro; en otros repos, solo si afecta a lo que estás haciendo
- Answer: ok
- Answered: 2026-12-30

## Q-8
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Vale el orden de versiones de docs/ddd.md §9?
- Recommendation: Sí: escuchar y revisar, recordar, cumplir, intuir, imaginar
- Answer: ok
- Answered: 2026-12-30

## Q-9
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Quieres que en el espejo te lleve la contraria?
- Recommendation: Sí, con ejemplos y solo en esa conversación
- Answer: ok
- Answered: 2026-12-30

## Q-10
- Refs: BR-3
- Status: answered
- Asked: 2026-12-30
- Question: ¿Se crea el repo privado de datos?
- Recommendation: Sí: recuerdos filtrados, respuestas, informes y la lista de repos con datos de clientes; el registro en crudo, no
- Answer: ok
- Answered: 2026-12-30

## Q-11
- Refs: BR-4
- Status: answered
- Asked: 2026-12-30
- Question: ¿Alta en gvsd con el nombre corto brain?
- Recommendation: Sí, suscrito solo a gw y shared-dealer
- Answer: ok
- Answered: 2026-12-30

## Q-12
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: ¿Se fusiona el PR #2 en v/0.1.0?
- Recommendation: Sí
- Answer: sí; con el CI en verde se fusiona sin preguntar y solo se pregunta para ir a main
- Answered: 2026-12-30

## Q-13
- Refs: BR-3
- Status: answered
- Asked: 2026-12-30
- Question: ¿Es correcta la lista de repos con datos de clientes (gitAndTasksOnly, en el repo privado)?
- Recommendation: Sí: tres repos, puestos por su nombre o descripción
- Answer: la lista vale, pero se leen también sus conversaciones; lo que salga de ellos se guarda solo en una carpeta local
- Answered: 2026-12-30

## Q-14
- Refs: BR-1
- Status: answered
- Asked: 2026-12-30
- Question: Retro 0.1.0, P1: ¿se quita la lista del check copiada en seis sitios y se deja check.sh como única orden?
- Recommendation: Sí
- Answer: sí
- Answered: 2026-12-30

## Q-15
- Refs: BR-2
- Status: answered
- Asked: 2026-12-30
- Question: Retro 0.1.0, P2: ¿las decisiones nuevas se apuntan en docs/ddd.md (clave decisionsFile)?
- Recommendation: Sí
- Answer: sí
- Answered: 2026-12-30

## Q-16
- Refs: BR-1
- Status: answered
- Asked: 2026-12-30
- Question: Retro 0.1.0, P3: ¿se guardan las cifras de gasto en .claude/gw/gw-opt-tokens.md?
- Recommendation: Sí
- Answer: sí
- Answered: 2026-12-30

## Q-17
- Refs: BR-1
- Status: answered
- Asked: 2026-12-30
- Question: ¿Se lleva v/0.1.0 a main cuando el CI esté en verde, con la etiqueta v0.1.0?
- Recommendation: Sí
- Answer: sí
- Answered: 2026-12-30

## Q-18
- Refs: BR-5
- Status: answered
- Asked: 2026-12-30
- Question: ¿Cómo se cierra el filtro de secretos? a) Una última ronda acotada: arreglar solo las 7 regresiones de br-5-review-3.md quitando las excepciones que las abren (ante la duda, tapar), comprobar que nada de lo que tapaba la versión anterior se lee salvo una lista escrita, y publicar con el resto en pending.md. b) Publicar solo la primera tanda (hallazgos 1-4, 7 y 8) con N1, N4, N7 y N8 arreglados, y dejar la segunda para otra versión. c) Seguir con rondas de revisión hasta que no quede ningún medio.
- Recommendation: a: el registro guarda el original y filtra al leer, así que tapar de más se corrige después; una fuga ya enseñada, no
- Answer: a
- Answered: 2026-12-30
