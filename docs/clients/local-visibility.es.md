# Qué ven otras aplicaciones en este dispositivo

[English](local-visibility.md) · [Русский](local-visibility.ru.md) · [Español](local-visibility.es.md)

Un nombre neutro hace que el cliente llame menos la atención en una lista normal
de procesos. No oculta el programa instalado a un administrador ni a una
aplicación con permisos suficientes, ni promete una conexión indetectable.

## El nombre del proceso en Linux

Para ejecutar el cliente Linux como usuario normal, active el mismo perfil que
se usa en macOS en su archivo de configuración existente. Estas entradas van en
el nivel superior de TOML, antes de secciones como `[socks]`:

```toml
local_stealth_profile = "local_hardened"
# Opcional: un nombre neutro propio en lugar de uno de la lista.
process_alias = "desk-helper"
```

Reinicie el cliente de la forma habitual. Sin `process_alias`, el perfil elige
`netd-helper`, `sysupdaterd` o `cacheagentd` al cargar la configuración. No cambia
continuamente el nombre de un proceso en ejecución. En Linux, el nombre propio
debe tener entre 1 y 15 letras ASCII, cifras, puntos, guiones o guiones bajos,
sin `aegis`, `frivane`, `vpn` ni `proxy`, sin distinguir mayúsculas. Un nombre
vacío no aplica el cambio; uno inválido genera un aviso.

Los perfiles están desactivados por defecto y el nombre no cambia.
`stealth_mode = "balanced"` también activa `local_hardened`; un perfil instalado
puede tenerlo ya activado. Para desactivar el cambio, ponga ambos perfiles en
`"disabled"` y elimine `process_alias`. El perfil compartido `local_hardened`
también desactiva la entrada alternativa automática y selecciona un directorio
oculto para el estado; son propiedades existentes de ese perfil.

Tras leer la configuración y antes de aceptar conexiones SOCKS, el cliente Linux
asigna el nombre al hilo principal con `PR_SET_NAME` y sustituye el `argv[0]`
original y los demás argumentos por el nombre neutro y relleno de ceros.
Con un procfs normal, `/proc/<pid>/comm` contiene entonces ese nombre y
`/proc/<pid>/cmdline` deja de mostrar la ruta y los argumentos originales.
No se necesita root. Antes de ese paso los datos originales son visibles
brevemente. No se borran registros previos del inicio del programa.

Un procfs restringido o una política de seguridad pueden impedir el cambio de
argumentos. El cliente continúa con un aviso; `comm` puede haber cambiado mientras
`cmdline` sigue igual o cambia parcialmente. Un aviso significa que el cambio no
está confirmado. macOS conserva su implementación existente del nombre del hilo;
las listas de procesos de distintos sistemas no tienen por qué comportarse igual.

## Qué sigue siendo visible

| Señal | Efecto del nombre neutro |
| --- | --- |
| Nombre del proceso y argumentos | Cambian en el inicio Linux como usuario descrito arriba, si el sistema lo permite. |
| Unidad systemd y configuración de inicio | No cambian; el servicio y su comando original siguen visibles. |
| `/proc/<pid>/exe` y ruta del ejecutable instalado | No cambian; los permisos del sistema controlan el acceso al enlace. |
| Nombre del paquete y base del gestor de paquetes | No cambian; los usuarios normales también pueden consultar algunos datos de instalación. |
| Nombre y presencia de TUN, y rutas | No cambian; el modo solo SOCKS no crea por sí mismo una interfaz TUN. |
| Archivos, entorno, registros e hilos de trabajo | Este ajuste no los borra; el acceso depende de los permisos. |

Root y el gestor de paquetes conservan su capacidad de inspeccionar la instalación.
El cambio de paquetes, unidades, rutas y TUN corresponde al futuro cambio general
de nombre a Frivane. Aquí no se modifican esos nombres.

## Cuando una aplicación se conecta por SOCKS

Una aplicación configurada para SOCKS conoce la dirección, el puerto y las
credenciales. Otros programas pueden descubrir sockets locales según los permisos
del sistema. Un puerto aleatorio y una contraseña reducen el descubrimiento
casual, pero no hacen invisible el servicio.

El servicio no envía un anuncio inicial. Si no se ofrece el método de autenticación
necesario o la contraseña es incorrecta, cierra sin texto de error. La selección
del método y la autenticación correcta solo envían bytes estándar de SOCKS.
Las respuestas CONNECT/UDP ASSOCIATE y los errores usan códigos numéricos y
campos de dirección SOCKS5, sin el nombre del proyecto ni cabeceras HTTP del
producto. El contenido de un sitio remoto pasa como datos del sitio; el cliente
no elimina nombres de ese contenido.

Esto no oculta los datos que usted introduce en la aplicación. Un usuario SOCKS
existente puede llamarse `aegis`: es una credencial, no un anuncio del servicio.
No considere estos ajustes una prueba de invisibilidad.

## Por qué una dirección residencial puede parecer más natural que un alojamiento

Esto afecta a un sitio remoto o a un observador de la red, no a la lista local
de procesos. Con permiso del titular, un servidor en la conexión doméstica de
un conocido usa una dirección de un proveedor de Internet normal. Su tráfico
puede parecer acceso de un usuario y dar menos motivos para clasificarlo como
salida de un centro de datos. Es una inferencia sobre la clasificación probable,
no una garantía contra bloqueos.

Los rangos de alojamiento son más fáciles de distinguir por el propietario de
la red y la reputación de sus direcciones. Por ejemplo, [MaxMind distingue el alojamiento y los posibles proxies residenciales](https://dev.maxmind.com/geoip/docs/databases/anonymous-ip/binary/).
Una dirección residencial también puede detectarse o bloquearse. No elimina
incoherencias de zona horaria, idioma del navegador, pila TCP o patrones de
tráfico. Las conexiones domésticas pueden tener CGNAT, cambios de dirección y
restricciones de conexiones entrantes; un nombre de proceso neutro no lo resuelve.

Descripción de Linux: [nombre del hilo](https://man7.org/linux/man-pages/man2/PR_SET_NAME.2const.html)
y [argumentos en procfs](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html).
