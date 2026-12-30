# Tercera revisión de BR-5 (`1fdc727...agent/BR-5-filtro`, cierre `1f84d30`)

Veredicto: **no se publica todavía**. De los 11 hallazgos de [la segunda](br-5-review-2.md), 8 quedan arreglados y 3 a medias (5, 9
y 10), pero los arreglos traen regresiones: cosas que `1fdc727` tapaba y ahora se leen. La sesión principal ha comprobado N1, N2,
N4, N5 y N8 ejecutando las dos versiones. Las líneas son las de `1f84d30`. Este archivo se borra cuando lo que quede haya
pasado a `pending.md`.

**Dato que cambia el peso de cada fallo:** el registro guarda el original y filtra al leer (`gvbr/registry.py`). Ni una fuga ni un
exceso quedan fijados: al mejorar el filtro, mejora también lo ya guardado. Lo que ya se haya enseñado no se recupera.

## Regresiones (R)

- N1, grave, `:428`. 100 cifras seguidas o más cerca de un nombre (`password reset 111…`) lanzan `AttributeError`, y con una señal
  así fallan `signals()`, `matching()`, `get()`, `versions()` y, por ellas, `forget`. Devolver `False` si no hay nombre.
- N2, grave, `:1136`. En JSON decodificado se leen valores de palabra y número o de 12 hexadecimales bajo `pass`, `psk` y `token`.
  Tapar por defecto en esos campos; exceptuar solo números cortos y palabras sueltas.
- N4, medio, `:1187`. En listas de argumentos se lee la clave de `["mysql", "-u root -p<clave>"]`.
- N5, medio, `:754`. «contraseña: la de casa es <palabra>» se lee: bastan tres palabras de enlace.
- N6, medio, `:868`. `Wifi(contraseña): <palabra>` y `f(password)=<palabra>` se leen. Solo tipos de commit, a principio de línea.
- N7, medio, `:663`, `:762`. Objeto o cadena sin cerrar: se leen el resto de la línea y las siguientes de una cadena abierta.
- N8, medio, `:377`. Borra texto: tras un `password=%s\n` dentro de un `printf` entre comillas se pierde el resto de la orden.

## Lo demás

- N3, medio, `:439`. `pass: '<palabra-número>'` entre comillas se lee.
- N9, medio, `:263`. `auth=(os.environ['U'], '<clave>')` y `auth=(get_user(), '<clave>')` se leen.
- N10, medio, `:754`. Se tapan enteras `password: required, min 8 chars` y «Contraseña: obligatoria, mínimo ocho caracteres».
- N11, leve, R, `:765`. Tras una llamada parcial, `API_KEY=$(cat x) <clave>` deja ver la clave.
- N12, leve, R, `:228`, `:263`. Se tapan un sha entre paréntesis tras «token», «clave primaria: <uuid>» y los métodos de `auth`.
- N13, leve, `:138`. `INPUT_TOKEN` y `LAST_PASS` no cuentan como secretos.
- N14, leve, `:1176`. Un argumento de más de 500 caracteres separa la orden de su `-p<clave>`.
- N15, leve, `:201`. `password = 'a' if x else '<clave>'` deja ver la segunda.
- N16, leve, `:162`. La lista `secrets/credential…` está dos veces.
- N17, leve. Coste al cuadrado con `password=a,b=`, `password: {{` y `&password=x` repetidos: 128 KB, de 12 a 20 s. Ya pasaba.
- `secrets:\n  db: <clave>` en YAML sin comillas se lee; ya pasaba.
