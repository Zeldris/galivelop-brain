# Segunda revisión de BR-5 (`6963ca5..44bdab2`)

Veredicto: **no se publica todavía**. El registro está bien; el filtro (`gvbr/redact.py`) tiene 4 graves y 7 medios. Lo reprodujo
el revisor ejecutando el código. `V` es un valor inventado con letras y dígitos, del tipo «palabra, número, letra». Las líneas son
las de `44bdab2`. Este archivo se borra cuando los arreglos estén subidos y lo que quede haya pasado a `pending.md`.

**Cómo arreglarlo:** el filtro lleva dos rondas en las que cada excepción abre fugas nuevas. Primero se quitan excepciones; solo
después se añaden reglas. Cada arreglo, con su test visto fallar.

## Graves

1. `:839` En una lista de argumentos, tapar un secreto devuelve en claro otro ya tapado: `["bash", "-lc", "API_KEY=V curl -u
   ana:V https://…"]` deja ver el primero. Juntar todos los tramos de cada elemento y aplicarlos a la vez.
2. `:437` (`container`) Un `"password": {` o `[` sin cerrar tapa hasta el final del texto: una línea de `grep`, un trozo de diff,
   una salida cortada, `"secrets": {`, `"passwordPolicy": {`, o un apóstrofo en un comentario aunque la llave cierre. Si no cierra,
   tapar solo mientras las líneas parezcan JSON, sin romper el caso de JSON cortado que ya tiene test.
3. `:109`, `:120`, `:127` Nombres corrientes que no cuentan como secretos: `TEST_TOKEN`, `TEST_PASS`, `K8S_TOKEN`, `N8N_API_KEY`,
   `N8N_ENCRYPTION_KEY`, `B2B_API_KEY`, `X-Authorization`, `HTTP_AUTHORIZATION`, y en JSON `test_token` y `authorizationHeader`.
   La regla dígito+letra, solo para nombres que parezcan aleatorios; `_COUNTED` devuelve «ordinary», no `None`; `authorization`
   admite prefijos y sufijos.
4. `:169` Un valor de 40 hexadecimales o un UUID queda en claro tras `token:`, `"token":`, `--token`, «el token es» y «la api key
   es». No son corrientes cuando el nombre es token, clave o api key.

## Medios

5. `:502` `auth=("ana", "V")` y `HTTPBasicAuth('ana', 'V')`: tapar el segundo literal.
6. `:810` JSON decodificado: `secret_id`, `secrets_prod`, `password_env`. En una mención, tapar lo que parezca clave.
7. `:500`, `:509` Valores tomados por llamada o referencia: con paréntesis en medio, `any,V`, tres palabras unidas por puntos. La
   excepción vale solo si la llamada o la referencia ocupa el valor entero.
8. `:268` Una barra y una `n` literales dentro del valor lo cortan y dejan ver el resto. Solo son fin de línea dentro de una cadena
   escapada.
9. `:288` Contraseñas de solo letras entre comillas en configuración: `pass: '…'`, `#define WIFI_PASSWORD "…"`.
10. `:288` Frases normales tapadas enteras: «**Contraseñas:** se guardan con bcrypt y nunca en claro», «password: must be at least 8
    characters long», `feat(password): add strength meter`. Si siguen varias palabras corrientes sin comillas, solo lo que parezca clave.
11. `:828`, `:844` Datos normales tapados: `["clave", "valor"]`, `{"clave": "timeout"}`, `{"pass": 57, "fail": 0}`. En listas de dos y
    números cortos, exigir que el valor parezca clave.

## Leves y tests sin cubrir

- `registry.py:283` A más de 100 niveles, `--match` no encuentra textos con comillas o saltos.
- `registry.py:120` Dos cuerpos distintos con la misma identidad: `"[1]"` a 100 niveles y `1` a 101. Muy raro.
- `redact.py:62` `sk-` repetido cuesta en proporción al cuadrado (40 KB, 6,4 s): acotar la búsqueda del dígito a 200 caracteres.
- `redact.py:594` Una clave de más de 200 caracteres delante de «como contraseña» deja ver el principio.
- Formas raras: usuario y clave de una URL con número y barra, `token_value=`, `cookies` con un objeto, `WiFi.begin`, claves con
  `<`, `>` o `|` en tablas, una marca pegada delante del valor.
- Cambios que ningún test nota. Registro: la paginación (nadie prueba más de 500 señales), la lista previa de `add`. Filtro:
  `(?!git@)`, `_MARK` y `_HIDDEN`, el recorte de etiquetas con una clave, `_COUNTED`, `_MANY_WORDS`, `_LONG`, los campos
  `key`/`variable`/`id`/`header`, los formatos `webhook` y `digitalocean`.
