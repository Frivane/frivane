# ECH en un servidor TCP propio

[Русский](own-server-ech.ru.md) · [English](own-server-ech.en.md).

ECH requiere configuración explícita y la opción de compilación `server-ech`.
Protege el puerto TCP principal `listen`, con TLS 1.3 y ALPN `h2` o `http/1.1`,
seguido del control de dispositivos y los límites existentes. UDP/QUIC y los
puertos separados de enrollment, carrier o SFU mantienen su propia configuración.

## Preparación

```sh
cargo build --locked --release -p aegis-server -p aegis-provision --features server-ech
```

AWS-LC SSL descifra ECH real; GREASE no cuenta como aceptación. HPKE usa
X25519/HKDF-SHA256. `SSL_marshal_ech_config` determina las suites anunciadas.
Prepare dos cadenas de confianza y dos claves TLS independientes:

- El certificado interno cubre `relay.example`, con los campos `cert` y `key`.
  Solo se envía tras aceptar ECH.
- El certificado público cubre `cover.example`, con `transport.ech.public_cert`
  y `transport.ech.public_key`. Su SAN solo contiene `public_name`; el CN no
  existe o coincide con ese nombre. No incluya nombres internos en su cadena.
  Un mismo certificado para ambas identidades se rechaza antes del handshake.

El callback comprueba `SSL_ech_accepted` antes de enviar Certificate. Sin ECH o
con un ECH rechazado solo se presenta la identidad pública. Para aceptar retry
configs, el cliente valida su cadena y `public_name`. Verifique ambas cadenas
antes de emitir un pin. Las claves TLS son PKCS#8 PEM sin cifrar, con permisos
privados. En Unix el archivo HPKE requiere `0600`; el directorio y sus ancestros
pertenecen al operador o a root y no permiten escritura ajena. Use un directorio
privado existente. Las mutaciones rechazan plataformas sin estas comprobaciones;
la publicación atómica requiere macOS o Linux y soporte del sistema de archivos.
No incluya secretos ni nombres reales en registros o argumentos inline.

## Emisión y activación

Ejecute localmente como propietario del archivo:

```sh
aegis-provision ech issue --key-file /var/lib/aegis/ech/keys.json --public-name cover.example
aegis-provision ech show --key-file /var/lib/aegis/ech/keys.json
```

`issue` valida el nombre DNS y construye ECHConfigList antes de escribir.
Componentes finales numéricos como `cover.123`, `cover.0x123` y `cover.0x` se
rechazan sin crear el archivo final. Se escribe el contenido completo en un inode
temporal `0600`, se sincroniza y se publica sin sustituir una entrada existente;
después se sincroniza el directorio. Un archivo temporal tras una interrupción
sigue siendo secreto. La salida solo contiene
`{"ech_config_list":"<base64 ECHConfigList>"}`. `show` exporta la lista actual.

El archivo persistente `keys.ech-lock` serializa los escritores. No lo elimine
mientras haya utilidades administrativas activas. La extensión `.ech-lock`, el
nombre `.ech-lock` y el prefijo `.ech-tmp-` están reservados, sin distinguir
mayúsculas ASCII. El nombre final debe ser ASCII, sin separador final ni
componente `.`. Los directorios superiores pueden usar Unicode. Ambas órdenes
rechazan directorios, enlaces simbólicos, propietarios ajenos o permisos inseguros
antes de crear archivos auxiliares. `issue` exige un destino ausente; `rotate`
exige un archivo regular del operador, `0600`, con un único enlace físico.
El lock exige las mismas propiedades. Las operaciones usan un descriptor de
directorio fijado y no siguen enlaces simbólicos. Los errores de escritura
limpian los auxiliares nuevos; conservan un lock ya existente. Los locks nuevos
contienen un marcador; los locks vacíos de versiones anteriores son compatibles.

Añada junto a los campos internos `cert` y `key`:

```toml
[transport.ech]
key_file = "/var/lib/aegis/ech/keys.json"
public_name = "cover.example"
public_cert = "/var/lib/aegis/tls/public.pem"
public_key = "/var/lib/aegis/tls/public.key"
```

Reinicie normalmente. Una configuración ECH sin `server-ech` falla antes de abrir
el puerto principal. También fallan claves ausentes, inválidas o inseguras.
Solo se entregan datos a la sesión si `SSL_ech_accepted == 1`. El handshake
externo puede autenticar retry configs, pero no admite dispositivos ni sesiones.
El control de dispositivos sigue siendo obligatorio e independiente.

Incluya `ech_config_list` en el perfil emitido y su digest existente. La utilidad
no vuelve a firmar perfiles, invitaciones ni bundles. Migre los perfiles existentes
por el procedimiento previsto. Para configuración explícita del cliente:

```toml
[relay]
server_name = "relay.example"
ech_config_list_base64 = "<base64 ECHConfigList>"
```

Con un pin, ECH es obligatorio. Frivane con Chrome/AWS-LC requiere
`chrome-like-tls`; Rustls también admite el pin. Se mantienen las comprobaciones
de CA, nombre, ALPN y mTLS interno. Use H2 y transporte TCP para este piloto.
Opcionalmente publique en su propia zona DNS:

```text
relay.example. IN HTTPS 1 . alpn="h2" ech=<base64 ECHConfigList>
```

La utilidad no cambia DNS ni añade descubrimiento automático. Entregue el primer
pin por un canal de confianza. La IP del servidor y el SNI externo siguen visibles.

## Publicación y recuperación tras una interrupción

Las escrituras simultáneas en el directorio de claves por otro proceso del mismo
usuario quedan fuera del modelo de amenazas: ese proceso ya puede sustituir la
clave. No ejecute otros escritores durante `issue`/`rotate`. El directorio no debe
permitir escritura al grupo ni a otros; se mantienen las comprobaciones obligatorias
de propietario y permisos, y el rechazo de enlaces simbólicos y físicos.

Las claves y locks nuevos usan un único cambio de nombre atómico sin reemplazo:
`renameatx_np(RENAME_EXCL)` en macOS y `renameat2(RENAME_NOREPLACE)` en Linux.
No hay alternativa con dos enlaces. Las operaciones usan el descriptor fijado del
directorio; una operación no admitida falla. La rotación usa el intercambio atómico
`RENAME_SWAP` / `RENAME_EXCHANGE` y conserva el inode anterior en el nombre temporal
hasta comprobar ambas generaciones.

Después del paso atómico, `fstatat` comprueba los nombres sin seguir enlaces.
Una discrepancia de inode detiene la orden con error y sin pin nuevo. No se hace
intercambio inverso, cambio de nombre inverso ni limpieza automática, incluido el
lock nuevo. Todos los archivos restantes se conservan. El error enumera nombres,
dev/ino y enlaces observados, identifica las generaciones nueva y anterior y muestra
una orden de recuperación para bash. Esta observación no impide más cambios del
mismo uid. Si el proceso externo ya eliminó o movió una generación fuera del
directorio, el error indica que no se observó su nombre; recuperarla requiere una
copia externa identificada por dev/ino.

Detenga todos los escritores y verifique la ruta del directorio fijado, propietario,
modo `0600` y dev/ino indicados antes de ejecutar la orden mostrada. Esta conserva
la entrada final ocupada en un directorio separado `.ech-recovery-…` y mueve la
generación nueva encontrada al nombre final mediante `mv -i --`. Si ya está en el
nombre final, no hay que moverla. Verifique la clave con
`aegis-provision ech show --key-file /ruta/keys.json`; para un lock recuperado,
repita el `issue`/`rotate` original. Conserve la generación anterior y la cuarentena
hasta verificar la recuperación. No reutilice nombres de otra ejecución ni elimine
`.ech-tmp-*` con comodines.

Una interrupción antes del cambio de nombre puede dejar un archivo completo `0600`
en `.ech-tmp-…`. Con los escritores detenidos, identifíquelo por formato (`ech show`
para una clave; el lock contiene `ECH writer lock v1`), propietario e inode.
Si falta el nombre final, ejecute
`mv -i -- /ruta/.ech-tmp-NOMBRE_EXACTO /ruta/keys.json` (para un lock, `keys.ech-lock`).
Si está ocupado, conserve primero esa entrada en un directorio privado separado,
como en el procedimiento mostrado; no la sobrescriba. Tras el rename nuevo, el
nombre final ya contiene el archivo completo con un enlace: verifique con `ech show`
o repita `issue` si solo se publicó el lock. Tras el intercambio, la clave nueva
está en el nombre final y la anterior en el temporal. Verifique la nueva con
`ech show` y conserve la anterior como copia secreta. La rotación normal correcta
solo elimina la entrada temporal anterior verificada; tras una interrupción,
retirarla es una decisión separada del operador. El solapamiento habitual sigue
impidiendo repetir la rotación demasiado pronto.

Versiones anteriores podían interrumpirse entre crear un segundo enlace físico
y eliminar el temporal, dejando `nlink > 1` en la clave o el lock. La preparación
busca `.ech-tmp-…` con el mismo dev/ino en el directorio fijado, sin seguir enlaces.
El error `ECH interrupted publication` enumera sus nombres exactos. No se elimina
nada automáticamente. Detenga los escritores administrativos. Con `lstat`, verifique
archivo regular, propietario, modo `0600` y el mismo dev/ino entre cada temporal
nombrado y la clave o lock final. Elimine solo los alias temporales verificados,
conserve el nombre final y el lock persistente, y repita la orden. No elimine todos
los `.ech-tmp-*` con un comodín ni retire un lock con utilidades activas. Otro enlace
físico, un enlace simbólico o contenido idéntico no justifican eliminar un archivo.
Si quedan enlaces sin explicar, deténgase para inspección manual. Si no se encuentra
un alias, el error también identifica la entrada final y su número de enlaces.

## Rotación y recarga

```sh
aegis-provision ech rotate --key-file /var/lib/aegis/ech/keys.json --overlap-secs 86400
```

El solapamiento permitido es de 1 a 604800 segundos. Solo se exporta la generación
actual; la anterior sigue descifrando durante el solapamiento. Los identificadores
son distintos. Otra rotación falla hasta que expire ese plazo. Mantenga el reloj
correcto. Antes de cada handshake, un worker recarga el archivo privado. Los cambios
de claves HPKE o de certificados y claves TLS crean un contexto inmutable nuevo,
sin reinicio. Un error de recarga rechaza conexiones nuevas hasta corregirse;
las sesiones establecidas continúan. Los tickets y la caché TLS están desactivados.

Al expirar el pin anterior, el cliente puede recibir `retry_configs` autenticados.
Solo se permite una nueva conexión con el `public_name` original y la misma
validación CA. Un segundo rechazo termina el intento y borra la rotación en caché.
No se migran nombres ni raíces de confianza. Pueden quedar bytes privados expirados
en el archivo hasta la próxima rotación; no se cargan en nuevos contextos.
El operador gestiona la retirada de las copias de seguridad.

## Comprobación

```sh
cargo test --locked -p aegis-ech-server
cargo test --locked -p aegis-client --bin aegis-client --features chrome-like-tls own_server_ech
cargo test --locked -p aegis-provision --features server-ech --test ech_cli
cargo test --locked -p aegis-server --lib --features server-ech outer_tls
```

Las pruebas usan nombres sintéticos y sockets locales. Cubren aceptación ECH real,
mTLS, solapamiento, retry autenticado, CA/nombre/pin incorrectos, recarga, FIN inverso,
permisos, enlaces, errores de escritura y sustituciones en el límite de publicación.
Las pruebas de interrupción salen del proceso sin ejecutar destructores y comprueban
el reintento. Esto no demuestra disponibilidad ante filtros reales, aceptación de
una versión instalada, ECH en QUIC ni ocultación de la IP.
