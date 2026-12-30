# Archivo de pendientes

## Pendiente

- README: vacío a propósito (decisión de la persona, 2026-12-30); se escribe tras BR-2, con su sección de licencias.
- `gvbr forget` borra hoy del registro. Cuando haya recuerdos, respuestas e informes (BR-8, BR-10), tiene que borrar también lo que
  cite la señal, y decidir qué se hace con el historial de git del repo privado, donde lo borrado sigue estando.
- Temporales de la máquina: peticiones enviadas a system-health (P-n4kfc5), terminal (P-yvd01q) y gw (P-6pka0b); comprobar cada Entrega y cerrarla con gvsd close.
- Revisión de BR-5, leves sin arreglar. Registro: `COMMIT` fuera del `try` de `_transaction`; `INSERT OR REPLACE` con un `seq`
  existente sustituye la señal; `--match` busca también en los nombres de campo; `get` repite en el error el texto recibido.
- Revisión de BR-5, leves sin arreglar. Filtro: un `BEGIN PRIVATE KEY` citado sin `END` tapa el resto del texto; «authorization:»
  y «cookie:» en prosa tapan la línea; faltan prefijos (`xapp-`, `dckr_pat_`, `hvs.`, `shpat_`, `gsk_`, `sbp_`, `lin_api_`, `xai-`,
  `tskey-`, `ATATT`, `pk_live_`).
- Filtro de secretos, fugas conocidas tras los arreglos de BR-5. Baratas de cerrar: firmas en URL (`sig=`, `X-Amz-Signature=`,
  `?code=`), `mysql -p X` con espacio, `sudo -S`, `smbclient -U ana%X`, `OTP`, `código 2FA`, `PIN 4821` sin signo, `contra:`,
  `login("ana", "X")` y `{"value": …, "name": "DB_PASSWORD"}` con el valor delante. Sin arreglo claro: contraseñas sin dígitos
  dichas en una frase, porque taparlas borra texto normal.
- `tests/test_redact.py` tarda unos 30 s, casi todo en las pruebas de tiempo con texto hostil; bajarlo sin quitar casos.
- Revisión de BR-5, leves sin arreglar. Tests: comprobar el valor de `secure_delete` y el filtro de `repo`; en `test_cli.py`, el
  motivo del código 2 y que la salida no venga vacía en los casos que solo miran ausencias.
- Filtro de secretos, fallos que ya estaban o se aceptaron al cerrar BR-5 (Q-18; la numeración es la de la tercera revisión).
  Fugas: `pass: '<palabra-número>'` entre comillas (N3); `auth=(os.environ['U'], '<clave>')` y `auth=(get_user(), '<clave>')` (N9);
  `API_KEY=$(cat x) <clave>` (N11); `INPUT_TOKEN` y `LAST_PASS` (N13); un argumento de más de 500 caracteres entre la orden y su
  `-p<clave>` (N14); `password = 'a' if x else '<clave>'` (N15); `["docker", "login -u ana -p <clave>"]`; `secrets:` con hijos en
  YAML sin comillas; una palabra sola de letras en un campo `clave` o `token` de un JSON decodificado. La más probable, y la
  primera que conviene cerrar: una lista en varias líneas sin comillas, `API_KEYS=(` o `passwords: [`.
- Filtro de secretos, texto normal que se tapa: «password: required, min 8 chars» y otras frases tras los dos puntos (N10); un sha
  entre paréntesis tras «token», «clave primaria: <uuid>» y los métodos de `auth` (N12). Ante la duda se tapa: el original sigue
  en el registro, y si se afina el filtro se vuelve a leer.
- Filtro de secretos, código: la lista `secrets/credential…` está dos veces (N16); coste al cuadrado con `password=a,b=`,
  `password: {{` y `&password=x` repetidos, de 12 a 20 s con 128 KB (N17).
