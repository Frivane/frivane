Idiomas: [Русский](install.md) · [English](install.en.md) · Español

# Frivane en OpenWrt 25.12 y 24.10

Este es un paquete preliminar para OpenWrt, no una versión publicada. Solo se ha
probado en routers virtuales x86_64. No se ha ejecutado en un router real y no se
ha medido la velocidad en el procesador de un router real. No lo instale en su
router principal.

## Qué incluye el paquete

El único paquete `frivane` contiene `frivane-client`, `frivane-openwrt-gateway`, la
pequeña utilidad en Rust `frivane-openwrt-control`, la configuración UCI, el
servicio procd, el manejador de cambios de interfaz, la protección de las
operaciones con paquetes y las licencias. En el router no hacen falta Python ni
systemd. Python se usa solo en la máquina de compilación y en las pruebas.

El segundo paquete, opcional, `luci-app-frivane` añade una
[página en LuCI](#página-en-luci). No depende del procesador.

| Firmware | Formato | Kernel | Estado |
| --- | --- | --- | --- |
| 25.12 | apk | 6.12 | en pruebas en un router virtual x86_64 |
| 24.10 | ipk | 6.6 | código y empaquetado escritos, aún no se ha ejecutado en un router |

Los programas dentro de ambos formatos son los mismos. Arquitecturas: `x86_64`,
ARM64 (`aarch64_cortex-a53` y otras) y ARMv7 con coma flotante por hardware. De
ellas, en un router, por ahora virtual, solo ha funcionado `x86_64`. El nombre de
la arquitectura de su firmware lo muestra `apk --print-arch` y, en 24.10,
`opkg print-architecture`. MIPS no es compatible.

El paquete requiere firewall4, nftables-json, uci, procd, procd-ujail, ip-full,
kmod-tun, kmod-nft-tproxy y kmod-nft-socket. Sus versiones deben corresponder al
firmware y al kernel. Los paquetes de dependencias individuales conservan sus
licencias. La aceleración de forwarding por hardware y por software debe estar
desactivada; las restricciones detalladas se describen en el
[contrato de la pasarela](gateway.md).

## Qué versión de OpenWrt se necesita

El paquete se compila con el SDK 25.12.6. Los programas estáticos no dependen de
la versión de las bibliotecas del router, mientras que los módulos del kernel el
paquete los toma del repositorio del propio firmware. Diferencias entre la
primera versión de la rama y la versión del SDK que afectan a la protección:

| Componente | 25.12.0 | 25.12.6 |
| --- | --- | --- |
| Kernel | 6.12.71 | 6.12.112 |
| dnsmasq | 2.91-r2 | 2.93-r1 |
| procd, procd-ujail | 2026.02.20 | 2026.03.13 |
| apk-mbedtls | 3.0.2 | 3.0.5 |
| ubus | 2025.12.02 | 2026.06.28 |
| nftables-json 1.1.6 | r1 | r2 |
| firewall4, netifd | r1 | r2 |

Qué significa esto para el propietario del router:

- el firmware recomendado es 25.12.6: el paquete se compila con su SDK y en él se
  realizan las [pruebas](testing.md). La matriz completa aún no se ha superado,
  véase [qué se ha comprobado](#qué-se-ha-comprobado-y-qué-queda);
- 24.10 es la rama anterior: OpenWrt solo publica para ella correcciones
  limitadas. Si su router lo permite, es mejor pasar a 25.12;
- la pasarela comprueba el par «versión y kernel». Un firmware con otro kernel se
  rechaza;
- los módulos `kmod-*` solo sirven para su propio kernel. En 25.12.0 hay que
  instalarlos desde el repositorio de 25.12.0; apk no aceptará los archivos de
  25.12.6;
- el firmware se actualiza antes de activar la protección: después se comprueba
  de nuevo su arranque.

## Instalación e invitación

Los comandos de esta sección están pensados para el propietario de un router de
pruebas con acceso root. La instalación, la activación, la actualización y la
eliminación las ejecuta el banco de pruebas. La introducción de una invitación
real no se comprobó en el banco de pruebas. Primero guarde una copia de seguridad
de la configuración de OpenWrt y asegúrese de tener acceso a la consola.

Para un paquete firmado con la clave de confianza instalada:

```sh
apk add /tmp/frivane.apk
```

El script de compilación crea un APK sin firmar. Solo para su propio archivo de
pruebas ya verificado se permite el explícito
`apk --allow-untrusted add /tmp/frivane.apk`.
En el firmware 24.10 el comando es otro:

```sh
opkg install /tmp/frivane.ipk
```

opkg verifica la firma solo de la lista de paquetes, y un archivo suelto lo
instala sin verificar. Antes de instalar, compare `sha256sum /tmp/frivane.ipk` con
la suma publicada.

El paquete se instala solo en un router en funcionamiento. No se puede incluir
en el generador de firmware (ImageBuilder): el script de instalación se negará.

El paquete deja `aegis.main.enabled=0`: la instalación no inicia el cliente ni
cambia las reglas de red. El enlace de inicio automático se crea, pero un
servicio desactivado no hace nada.

Introduzca la invitación de forma interactiva:

```sh
frivane-openwrt-control invite
```

Tras el aviso, pegue la invitación en una sola línea y pulse Enter. El eco del
terminal está desactivado. La invitación no es un argumento del comando y no
llega al historial del shell. No use `echo ПРИГЛАШЕНИЕ`, variables de la línea de
comandos, `set -x` ni la grabación de la sesión del terminal. Para la
automatización se puede pasar por stdin un archivo protegido de antemano:
`frivane-openwrt-control invite < /защищённый/файл`.

Se usa el mismo análisis de invitaciones en Rust que en la aplicación de Linux y
después los comandos existentes del cliente `device prepare`, `bundle-inspect`,
`redeem`, `bundle-ready` y `bundle-render`. La salida de los comandos hijos está
suprimida. La invitación se guarda temporalmente en `/etc/aegis/invitation` con
permisos 0600 dentro de root:0700 y se elimina tras una configuración correcta.
Tras una interrupción, ejecute:

```sh
frivane-openwrt-control resume
```

La configuración no activa la protección por sí sola. Esta versión necesita
direcciones numéricas de servidores en la invitación: la lista de salida
permitida se crea a partir de los endpoints TCP/UDP reales en
`/etc/aegis/gateway-egress.json`. No se añaden DNS para buscar el servidor ni un
endpoint UDP inventado. Si no hay un perfil compatible, la configuración se
niega y conserva los datos para continuar.

## Activación

Compruebe LAN/WAN en `/etc/config/aegis`; por defecto son las interfaces lógicas
`lan` y `wan`. IPv6 permanece bloqueado. Esta versión no declara un perfil de
túnel IPv6. Tras comprobar la compatibilidad de la invitación y de la pasarela:

```sh
frivane-openwrt-control enable
frivane-openwrt-gateway status --json
```

El comando `enable` primero solo lee la admisión de la aceleración. Si la
rechaza, no escribe en UCI y no inicia el servicio. Desactive `flow_offloading` y
`flow_offloading_hw`, así como los aceleradores independientes, guarde la
configuración y reinicie el router. Las conexiones abiertas ANTES de activar la
protección deben cortarse; la ausencia del objeto flowtable no demuestra que los
flujos por hardware se hayan limpiado. Escribir a mano `enabled=1` omite esta
admisión y no es el comando de activación.

La desactivación devuelve a los dispositivos domésticos la salida directa fuera
del túnel, por eso requiere confirmación:

```sh
frivane-openwrt-control disable --allow-direct
```

El comando primero quita el inicio automático, luego detiene el servicio, retira
la prohibición y comprueba que se ha retirado. Si se interrumpe, la prohibición
permanece; se puede repetir el comando.

Mientras la protección está activada, `frivane-openwrt-gateway remove`,
`apk del frivane` y `opkg remove frivane` se niegan y nombran este comando; la red
doméstica permanece cerrada entretanto.

El servicio primero llama a `close`, comprueba la configuración, prepara una copia
cerrada de los datos en `/var/run/aegis/client`, entrega el cliente a procd y
llama a `apply`. La propia pasarela comprueba el marcador de preparación del
cliente y su proceso. Si el cliente no está listo tras 30 intentos, el arranque
se niega y la prohibición de salida directa permanece. La detención de un
servicio activado también llama a `close`, no a `remove`.
Si el S19 temprano cerró el reenvío pero netifd aún no está listo, el manejador
ifup/ifupdate repite el arranque tras un `close` correcto. Un cliente en
funcionamiento no se reinicia. Con el mismo número de arranque, `S19aegis`
precede a `S19firewall`, y después va `S20network`. La primera prohibición y el
nft include se crean sin netifd. El script include habitual con
`fw4_compatible=1` lanza un intento de recuperación tras fw4 start/reload; su
presupuesto total es de 120 segundos, sin reload anidado.
El comando `/etc/init.d/firewall stop` borra también la tabla de la pasarela.
Después, internet para la casa queda cerrado, no abierto directamente: esto lo
sostienen las [reglas de enrutamiento](gateway.md#запасной-запрет-маршрутизации).
El túnel lo restablece `/etc/init.d/firewall start`.
Un fallo lanza un `seal` independiente, al que se asignan otros 60 segundos de este presupuesto. Si el propio nft no está disponible, el comando informa de un error de cierre repetido.

Los datos persistentes permanecen como root:0700 en `/etc/aegis`. El cliente se
ejecuta con un usuario aparte, `aegis-gateway`, con dos capabilities.
`CAP_NET_RAW` la necesita el backend TPROXY existente para `IP_TRANSPARENT`.
`CAP_NET_BIND_SERVICE` hace falta para las respuestas UDP: el cliente responde a
la casa desde la dirección y el puerto del servidor al que se dirigió, y los
puertos por debajo de 1024, incluidos 53 y 443, el kernel de otro modo no los
permite. El cliente no tiene `CAP_NET_ADMIN`. Esto no es aislamiento frente a un
proceso malicioso con raw sockets; el modelo de amenazas se describe en el
contrato de la pasarela.

Aquí ujail descarta el UID y las capabilities sin namespace de PID ni de mount:
la pasarela compara el PID de ready.json con el `/proc` del host. En procd 25.12,
activar el namespace de mount activa también el de PID y rompe esta comprobación.
Los originales de las claves no son accesibles para el cliente; la copia
temporal tiene los permisos del usuario del cliente y se elimina al reiniciar.
Los cambios de la copia temporal no se escriben de vuelta en el almacenamiento
persistente; no se declara la renovación automática de la identidad a través de
esta copia.

procd admite cinco reinicios rápidos con pausa de cinco segundos y una ventana de
3600 segundos. Se han establecido los límites: 768 MiB de memoria virtual, 4096
descriptores de archivo, core dump prohibido. No se ha medido si la memoria del
router es suficiente. El stdout/stderr del cliente no se envía al registro del
sistema.

## Página en LuCI

Tras instalar `luci-app-frivane`, en LuCI aparece «Servicios → Frivane». La página
está en ruso, inglés y español; el idioma se toma de LuCI. En ella se ve el
estado de la protección, se puede aceptar una invitación y activar y desactivar
la protección. La actualización y la eliminación siguen en la línea de comandos.

- Un estado desconocido la página lo muestra como no confirmado, no como
  protección.
- La invitación llega al router en el cuerpo de la petición y se pasa al
  programa por stdin. No llega a la dirección, al registro ni a la
  configuración. Si LuCI se abre por HTTP normal, la página avisa: la red
  doméstica verá la invitación.
- La activación y la aceptación de la invitación tardan hasta dos minutos.
  Continúan aunque se cierre la página; la segunda acción no empezará hasta que
  termine la primera.
- El permiso de «solo lectura» en LuCI da únicamente la visualización del
  estado.

La página todavía no se ha abierto en un LuCI real: se ha comprobado su lógica
con un DOM simulado y las respuestas del programa en las pruebas.

## Actualización y eliminación

**Desde 0.3.54 en x86_64.** El actualizador instalado solo acepta el nombre
`aegis`. Usa primero el paquete de transición 0.3.55-r0 y después 0.3.55-r1.
Espera a que ambos estén disponibles para tu firmware. Mantén la protección
activa y conserva `/etc/config/aegis`. Usa acceso local porque el servicio se
detiene durante la actualización. Comprueba el espacio libre como se explica
abajo, verifica el SHA256 publicado de cada archivo y cópialos a las rutas
indicadas con root como propietario. Usa APK firmados con una clave de confianza.
Si no tenías LuCI, omite la línea de `luci-app-frivane`.

**25.12 (APK)**

```sh
aegis-openwrt-control upgrade /tmp/frivane-transition.apk &&
frivane-openwrt-control upgrade /tmp/frivane.apk &&
frivane-openwrt-control upgrade /tmp/luci-app-frivane.apk &&
/etc/init.d/aegis start
```

**24.10 (IPK)**

```sh
aegis-openwrt-control upgrade --allow-untrusted /tmp/frivane-transition.ipk &&
frivane-openwrt-control upgrade --allow-untrusted /tmp/frivane.ipk &&
opkg install /tmp/luci-app-frivane.ipk &&
/etc/init.d/aegis start
```

**Actualizaciones posteriores**

Copie el nuevo paquete a un archivo de root sin permiso de escritura para otros
usuarios:

```sh
frivane-openwrt-control upgrade /tmp/frivane.apk
/etc/init.d/aegis start
```

apk desempaqueta la nueva versión junto a la anterior, por lo que durante la
actualización hace falta espacio libre para toda la versión nueva: para x86_64
ahora son 42 MiB, y el APK ocupa otros 16 MiB en `/tmp`. En las particiones
ubifs y jffs2, que comprimen, solo se comprueba el tamaño del propio APK. Si hay
menos espacio, el comando se niega de antemano y no detiene el cliente. La imagen
estándar de OpenWrt para x86 tiene una partición raíz de 104 MiB: el paquete se
instala en ella, pero no se puede actualizar en el sitio mientras la partición no
se amplíe. Para ver el espacio libre: `df -h / /overlay`.

En 24.10 el archivo tiene la extensión `.ipk`. opkg exige espacio para el tamaño
completo desempaquetado en cualquier partición y reemplaza los archivos en el
sitio. No puede verificar la firma de un archivo suelto, por eso el comando exige
una opción explícita: compruebe el SHA256 y ejecute
`frivane-openwrt-control upgrade --allow-untrusted /tmp/frivane.ipk`.

Para su propio paquete de pruebas sin firmar, el comando acepta explícitamente
`upgrade --allow-untrusted /tmp/frivane.apk`. Sin esta opción, apk verifica la
firma. La utilidad comprueba el nombre del paquete, cierra la salida antes de
detener el cliente e inicia la actualización. El ejecutor común limita los
comandos del sistema a 60 segundos y los comandos de apk a 600 segundos,
incluidos los pipes y los procesos hijos. Ante un error la red no se abre.
`/etc/aegis` no se
elimina; la configuración UCI está declarada como conservable. El paquete no
reemplaza una configuración modificada sin las reglas de tratamiento de
configuración del propio apk.

En apk 3.0.5 un error en `pre-deinstall` **no detiene la eliminación**. Esto se
comprobó con transacciones reales en una base de datos de usuario aparte. Por eso
se instala un `/etc/apk/commit_hooks.d/aegis` global: con la protección activada
o en estado desconocido, rechaza todas las transacciones habituales de apk. El
hook no recibe la lista de cambios y no puede distinguir de forma fiable la
eliminación de aegis de otra operación. Solo se permite la actualización
mediante la utilidad Rust instalada, con comprobación de los procesos padre. Esto
significa también que, con la protección activada, no se pueden modificar otros
paquetes con apk de forma habitual.

opkg en 24.10 funciona de otro modo: el rechazo del script `prerm` cancela la
eliminación y la actualización del propio paquete `frivane`; la protección no toca
los demás paquetes. El rechazo se
comprobó en un router de prueba 24.10.8.

No use `opkg remove --force-remove` ni `apk del --no-commit-hooks`: eluden el
rechazo y dejan el bloqueo del reenvío sin un programa que lo retire. El bloqueo
está guardado en un archivo que fw4 lee en cada arranque, así que reiniciar no
lo retira por sí solo: la red doméstica se queda sin internet, no hay fugas, y
SSH desde la LAN al router sigue funcionando. Si el paquete ya se eliminó así,
ejecute en el router:

```sh
rm -f /usr/share/nftables.d/ruleset-pre/90-aegis-gateway.nft
uci -q delete firewall.aegis_gateway; uci commit firewall
reboot
```

Tras el reinicio el bloqueo se retira. Estos comandos se comprobaron en routers
de prueba 25.12.6 y 24.10.8.

Para restablecer deliberadamente la salida normal y luego eliminar el paquete:

```sh
frivane-openwrt-control disable --allow-direct
frivane-openwrt-gateway status --json
apk del luci-app-frivane frivane
```

En 24.10, en lugar de la última línea: `opkg remove luci-app-frivane frivane`.
El paquete `luci-app-frivane` se indica si está instalado.

Antes de la eliminación se espera `status=open`. Si el estado es desconocido, la
eliminación se niega y muestra los comandos. La eliminación en sí no llama a
`remove`. Los datos de la invitación y de las claves en `/etc/aegis` no se borran
automáticamente.

## Sysupgrade

`/lib/upgrade/keep.d/aegis` enumera los datos persistentes, UCI, el servicio, el
inicio automático, los binarios, el hook de apk, las capabilities, las licencias
y el fw4 include persistente que crea la pasarela. `/var/run/aegis` no se
conserva. Antes de actualizar el firmware, compruebe la lista de `sysupgrade -l`
y la copia de seguridad.

Keep.d conserva los archivos, pero no garantiza que las dependencias se instalen
en el nuevo firmware. La nueva imagen debe contener procd-ujail, firewall4,
nftables-json compatibles y los módulos precisamente del nuevo kernel. La
conservación del usuario, de los registros de apk, de la prohibición temprana
antes de levantar la red y el comportamiento de fw4 tras sysupgrade requieren una
comprobación aparte en el dispositivo. Los archivos de la página de LuCI no están
en esta lista; tras cambiar el firmware su paquete se instala de nuevo. Sin esa
comprobación, la protección continua al cambiar de firmware no está confirmada.

## Qué se ha comprobado y qué queda

Estado a 11.12.2026. Las pruebas se hacen en routers virtuales x86_64 con
OpenWrt 25.12.6. La matriz completa de 26 casos sobre un único conjunto final
**aún no se ha superado**, por lo que el paquete no se considera verificado.

En conjuntos intermedios se aceptaron, en ejecuciones separadas:

- la activación de la protección y la prohibición del modo no admitido
  `ipv6=tunnel`;
- la detención y el arranque del firewall, `fw4 reload`, `network restart`, la
  recreación de la LAN;
- el reinicio del router;
- la caída y el bloqueo del cliente;
- el rechazo con la aceleración por software;
- la actualización, incluido el rechazo por falta de espacio, la eliminación del
  paquete y el rechazo a eliminar un paquete activado;
- la medición de velocidad directa y a través del túnel;
- el estado antes de la instalación y el arranque cerrado tras un reinicio.

Los conjuntos eran distintos, por eso todo esto se repite en el final.

No se ejecutaron: `server_unreachable`, `wan_down`, `wan_new_address`,
`established_killed`, `established_stopped`, `ipv6_block`, `offload_hardware`,
`remove`.

Quedan fuera de estas pruebas:

- un router real de cualquier modelo y la velocidad en su procesador;
- OpenWrt 24.10 en su totalidad: instalación, protección, actualización y
  eliminación mediante opkg;
- la página de LuCI en un LuCI real;
- el enmascaramiento de TLS como Chrome desde el router. El banco de pruebas
  anterior usaba TLS normal, y todas sus capturas muestran TLS normal. Tras la
  invitación, el perfil elige la forma de Chrome. Fuera del router, la
  compilación de prueba del cliente para aarch64 musl envía en esta ruta una
  primera petición TLS que coincide con la grabación de Chrome 157 real y con la
  compilación glibc. El banco de pruebas se ha corregido y ahora comprueba por sí
  mismo cada una de estas peticiones del router, pero tras la corrección no se ha
  ejecutado;
- la velocidad tras una invitación real. La medición anterior (4,5–8,3 Mbit/s
  frente a 109–111 directo) no se aplica a ella: el banco de pruebas entraba con
  el `auth_token` común, y en esta ruta antigua el cliente hace pausas
  deliberadas entre porciones de envío. La invitación siempre da acceso con la
  clave del dispositivo, donde no hay tales pausas. En Linux sin router, el envío
  con la clave del dispositivo iba a 2,5–3,5 Gbit/s, y con el token común a
  3–82 Mbit/s. El banco de pruebas se ha pasado a la clave del dispositivo; esta
  medición aún no se ha repetido en el router;
- la red aarch64: para ella solo están previstas la instalación y la ejecución
  de comandos;
- la introducción de una invitación real;
- OpenWrt 25.12.0 con este conjunto.

El kernel del router envía por sí mismo a la WAN informes de servicio MLDv2 sobre
sus grupos IPv6. No contienen datos de la casa, el paquete no los suprime y
[no se consideran una fuga](testing.md#исключение-mldv2-ядра-роутера).

El router comprueba su propia hora directamente, fuera del túnel: el servicio
`sysntpd` de OpenWrt pregunta a servidores de hora por NTP (UDP 123). Esta
consulta solo pregunta «qué hora es» y no lleva datos ni direcciones de los
dispositivos de la casa. El servidor de hora y el proveedor ven la dirección
externa del router y que comprueba su reloj. Las consultas de hora de los
dispositivos de la casa no salen fuera del túnel. Estas
consultas del router [no se consideran una fuga](testing.md#исключение-ntp-роутера).
Comprobar la hora a través del túnel está previsto más adelante.

La compilación, el empaquetado y la firma se describen en las
[instrucciones aparte](build.md).
