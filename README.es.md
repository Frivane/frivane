<h1 align="center">Frivane</h1>

<p align="center"><b>Tu propio túnel para redes que bloquean, ralentizan o cortan las conexiones.</b><br>
Servidor propio · una clave por dispositivo · sin servicio central · Rust</p>

<p align="center">
<a href="https://github.com/Frivane/frivane/releases/latest"><img alt="Versión" src="https://img.shields.io/github/v/release/Frivane/frivane"></a>
<a href="LICENSE-MIT"><img alt="Licencia" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue"></a>
</p>

[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md)

Desde la 0.3.55 los paquetes de Linux y OpenWrt se llaman `frivane`, y en Linux funcionan los comandos `frivane-client`, `frivane-server` y `frivane-desktop`. Los servicios, las rutas de configuración y los demás programas conservan por ahora el nombre `aegis`; los comandos antiguos siguen funcionando.

Frivane es un túnel alojado en tu propio servidor para redes que usan inspección profunda de paquetes (DPI) para ralentizar, cortar o bloquear conexiones. Instalas un nodo de retransmisión en un servidor Linux que alquilas, invitas a tus dispositivos y envías por él el tráfico de una aplicación o de todo el dispositivo. En cada dispositivo, un componente llamado **Brain** observa el resultado de las conexiones y elige qué ruta permitida probar a continuación.

Está pensado para personas que puedan administrar un servidor pequeño para sí mismas, su familia o su equipo, y para quienes desarrollan o investigan transportes resistentes a la censura. El cliente, el nodo de retransmisión y el instalador están escritos en Rust.

**Versión 0.3.55.** La primera versión pública fue la 0.3.50. No hay un servicio central ni una cuenta de Frivane: todo funciona en un servidor bajo tu control.

**Actualizar desde la 0.3.54.** Ejecuta otra vez el mismo comando de instalación de Linux; un dispositivo registrado muestra `Updated to 0.3.55` y no necesita una invitación nueva. [Actualizar desde paquetes descargados](docs/users/linux/install.md#update-and-version-rollback) · [Notas de la versión 0.3.55](docs/RELEASE-NOTES-0.3.55.md)

**Sistemas y procesadores compatibles**

- **Linux** (cliente, Linux Desktop y servidor): Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8 en **x86_64** (Intel/AMD) y **arm64** (aarch64).
- **macOS** 14.4 o posterior en **Apple Silicon** (M1 y posteriores). Los Mac con procesador Intel no son compatibles.
- **Android** 10 o posterior en teléfonos y tabletas **arm64**.
- **OpenWrt** 25.12 y 24.10 en routers: solo paquetes de prueba preliminares, no una versión; por ahora probados en routers virtuales. [Guía de OpenWrt](docs/platforms/openwrt/install.es.md)
- **Windows 11** en **x64**: el kit estándar usa el controlador de red Wintun, con Secure Boot activado. Un kit opcional con el controlador propio de Frivane solo funciona en el modo de prueba de Windows. Windows 10 y Windows 11 en ARM64 no son compatibles. [Guía de Windows](docs/platforms/windows/friends-guide-es.md)

[Inicio rápido](#inicio-rápido) · [Descargas](#descargas) · [Cómo funciona](#cómo-funciona) · [Tecnología](#tecnología) · [Modelo de amenazas](#modelo-de-amenazas) · [Tu propio servidor](#tu-propio-servidor) · [Compilar desde el código fuente](#compilar-desde-el-código-fuente)

## Inicio rápido

Tres pasos, en un servidor que tú controlas:

1. Consulta los [requisitos del servidor](#requisitos-del-servidor) e [instálalo paso a paso](#instala-tu-servidor-paso-a-paso) desde tu ordenador por SSH. En un Mac, usa **Own Server…**.
2. Acepta tu primera invitación en el dispositivo que quieras conectar y pulsa **Connect** en la aplicación o inicia el cliente Linux.
3. [Invita a otra persona](#invita-a-otra-persona), con una invitación distinta para cada dispositivo.

### Comandos de uso diario del cliente de sistema Linux

| Tarea | Comando |
| --- | --- |
| Estado | `sudo systemctl --no-pager status aegis-client.service` |
| Versión | `sudo frivane-client --version` |
| Perfil activo | `sudo aegis-client profile show` |
| Detener / iniciar | `sudo systemctl stop aegis-client.service` · `sudo systemctl start aegis-client.service` |
| Registro del cliente | `sudo tail -f /var/log/aegis-client/runtime-events.jsonl` |
| Validar la configuración antes de usarla | `aegis-client --config client.toml --validate-config` |

Ayuda y recuperación: [recuperación en Linux](docs/users/linux/recovery.md) · [modos de Linux](docs/users/linux/modes.md) · [todas las guías](docs/users/README.md)

## Descargas

| Plataforma | Archivo en [Releases](https://github.com/Frivane/frivane/releases/latest) | Notas |
| --- | --- | --- |
| Linux: Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8 (x86_64, arm64) | `frivane-client_*.deb`, `frivane-client-*.rpm`, `frivane-*-linux-*.tar.gz` | Los paquetes del servidor y los paquetes de Linux Desktop (`frivane-desktop`) están en la misma versión. [Linux Desktop con un solo comando](#linux-desktop-instalación-con-un-solo-comando) · [Guía de instalación](docs/users/linux/install.md) |
| macOS 14.4+ (Apple Silicon) | `Frivane-macOS-75.zip` | Firmado con Developer ID y notarizado por Apple. Incluye la ventana **Own Server…** |
| Android 10+ (arm64) | `Frivane-Android-0.3.55-r11.apk` | [Guía de uso](docs/platforms/android/user-guide.es.md) |
| Windows 11 (x64) | `Frivane-Windows-0.3.55-x64.zip` | Kit estándar con el controlador Wintun; Secure Boot sigue activado. Los programas aún no tienen firma de código, así que SmartScreen puede avisar. [Guía de Windows](docs/platforms/windows/friends-guide-es.md) |
| Windows 11 (x64), controlador propio, opcional | `Frivane-Windows-0.3.55-x64-own-driver-test-mode.zip`, `frivane-test-mode-driver.cer` | Solo en el modo de prueba de Windows, que activas tú. Compara la huella del certificado con la de la página de la versión antes de confiar en él. |
| OpenWrt 25.12 / 24.10 (x86_64, aarch64_cortex-a53), preliminar | `frivane-0.3.55-r1.*.apk`, `frivane_0.3.55-r1_*.ipk`, `luci-app-frivane*`; transition `frivane-transition-0.3.55-r0.*.apk`, `frivane-transition_0.3.55-r0_*.ipk` | Paquetes de prueba preliminares, no una versión y sin firma; sumas en `SHA256SUMS-openwrt`. Un router con la 0.3.54 instala primero el paquete de transición. No los instales en tu router principal. [Guía de OpenWrt](docs/platforms/openwrt/install.es.md) |

En Windows, mientras la protección está activa, los dispositivos de la red local (impresoras, carpetas compartidas, un servidor doméstico por su dirección local) quedan bloqueados. Elige «Desconectar» para llegar a ellos.

### Verifica las descargas

Los manifiestos de Linux tienen firmas Ed25519 separadas. Compruébalas con la [clave pública de la versión](scripts/release-ed25519-public.pem) de una copia de confianza de este repositorio (OpenSSL 3 o posterior):

```sh
openssl pkeyutl -verify -pubin -inkey scripts/release-ed25519-public.pem -rawin \
  -in release.manifest.json -sigfile release.manifest.json.sig
```

Después compara el SHA-256 de cada paquete con el del manifiesto verificado. `SHA256SUMS-linux`, `SHA256SUMS-macos-android` y `SHA256SUMS-windows` son las listas de sumas de esta versión, y `windows-release.manifest.json` está firmado con la misma clave; una suma de comprobación por sí sola no acredita su autoría. Mantén activadas las comprobaciones de firma de macOS y Android.

### Linux Desktop: instalación con un solo comando

Linux Desktop es la aplicación de Linux con ventana. Se une a tu servidor con un archivo de invitación y envía todo el dispositivo por el túnel. Instalarla no significa todavía que pueda proteger tu ordenador: la 0.3.55 rechaza los ordenadores normales con Ubuntu 24.04 o Debian 13; consulta las limitaciones conocidas más abajo. En Ubuntu 24.04 / 26.04, Debian 13 y AlmaLinux 9.8, un solo comando comprueba el manifiesto firmado de la versión, elige los paquetes del cliente y de Desktop para tu sistema y los instala. En Ubuntu y Debian, actualiza antes las listas de paquetes; con listas antiguas la instalación puede fallar:

```sh
sudo apt-get update
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

En AlmaLinux, omite la primera línea. La instalación con un solo comando admite AlmaLinux 9.8. En AlmaLinux 9.9 se detiene y remite al [cliente solo SOCKS](docs/users/linux/install.md#enrolled-socks-only-device), que allí funciona. Al terminar, el instalador abre la ventana de invitación o muestra `frivane-desktop --no-gui join` para ejecutarlo en una terminal. Linux Desktop solo se une a un servidor instalado en el modo predeterminado `full-wide-tun`. [Guía del cliente](docs/users/client-guide.en.md)

**Limitaciones conocidas de Linux Desktop**

- En el modo de todo el dispositivo, Linux Desktop compara el kernel en uso y algunos paquetes del sistema con una lista de versiones revisadas. Con un kernel nuevo que no está en la lista, la configuración se detiene con `kernel_unreviewed` hasta que actualices Frivane a una versión que lo incluya.
- **0.3.55 en Debian 13 con protección de todo el dispositivo (kernel cloud x86_64, servidores y máquinas virtuales): no reinicies si se ha instalado un kernel nuevo.** En nuestras pruebas la máquina se detuvo después durante el arranque, sin red ni SSH. Las actualizaciones automáticas de Debian (`unattended-upgrades`) pueden instalar el kernel nuevo por sí solas; el error queda entonces solo en `/var/log/unattended-upgrades`, así que puede que no veas ningún aviso. Con `apt upgrade` el error aparece en pantalla: `AEGIS: rollback/uninstall the Debian 13 boot policy before kernel/initramfs updates`. Antes de cualquier reinicio, compara `uname -r` con los kernels de `/boot`; si hay uno más nuevo, no reinicies todavía. No elimines el kernel nuevo a mano ni ejecutes `update-grub`: en nuestra prueba la máquina tampoco arrancó tras eliminar el kernel. Si la máquina ya no arranca, sigue los [pasos de recuperación](docs/users/linux/debian-13-recovery.md#español). Si aún no se ha reiniciado, sigue antes los [pasos previos al reinicio](docs/users/linux/debian-13-recovery.md#before-restart-es).
- **No elimines todavía la 0.3.55 de un dispositivo con protección de todo el dispositivo.** Su propia eliminación completa (`aegis-ubuntu-uninstall.sh purge`) se detiene con `initrd ownership manifest differs from source`. Tras ese rechazo, el cliente, la protección, tu acceso y la conexión por la VPN siguen funcionando. Lo confirmamos en Ubuntu 24.04 arm64; según el código, x86_64 probablemente también está afectada. Tampoco elimines el paquete con `apt`: puede quedar eliminado a medias. Lo corregimos en la próxima versión; espera a que salga.
- **La configuración nueva de todo el dispositivo de la 0.3.55 se detiene en Ubuntu 24.04 y 26.04 con las actualizaciones actuales.** Los paquetes se instalan, pero después la configuración se detiene porque esta versión no conoce los paquetes nuevos del sistema. La ventana o el terminal puede mostrar solo `action refused`. En nuestras pruebas en x86_64 la VPN no se activó y el internet normal siguió funcionando, también tras reiniciar. No instales paquetes antiguos del sistema y conserva las actualizaciones.
- **Ordenadores normales con Ubuntu 24.04 (`linux-image-generic`) o Debian 13 (`linux-image-amd64`): todavía sin protección de todo el dispositivo, y la próxima versión no lo cambia.** Un servidor con uno de estos paquetes del kernel se rechaza igual. En estos dos sistemas solo la hemos probado con los kernels para servidores en la nube. No elimines paquetes del sistema para evitar el rechazo. Ubuntu 26.04 no se ha probado en un ordenador normal. Por ahora usa un Mac, un teléfono Android o un PC con Windows; para ese dispositivo crea en el servidor una invitación nueva.
- **Debian 13 con 0.3.55: no hay internet y `systemctl is-active aegis-client` responde `failed`.** Si el servidor rechazó este dispositivo durante unos dos minutos, el cliente deja de intentarlo y la red sigue cerrada. Cuando el servidor vuelva a funcionar, ejecuta `sudo systemctl start aegis-client`. Si tu servidor estaba suspendido o en pausa, ejecuta antes en él: `sudo systemctl start aegis-own-registry-refresh.service`.
- **No instales una lista de servidores (`aegis-client fleet install`) en un equipo que comparte la VPN con una red doméstica.** Con la 0.3.55 la red doméstica funciona entonces solo hasta el siguiente reinicio de ese equipo: después se queda sin internet y el certificado de la puerta de enlace ya no se renueva. Si instalaste una lista y **todavía no has reiniciado el equipo**, apártala ahora: `sudo sh -c 'mkdir -p /root/frivane-list && mv /var/lib/aegis-identity/client/*fleet* /root/frivane-list/'`. La red doméstica sigue funcionando, también tras un reinicio, con el servidor de su invitación. Si después de instalar la lista el equipo se reinició **una sola vez** y la red doméstica no tiene internet, no lo reinicies de nuevo. Aparta la lista con la orden de arriba y ejecuta después estas dos: `sudo systemctl reset-failed 'aegis-auto-gateway-*'` y `sudo systemctl start aegis-auto-gateway-authority`. En nuestra prueba, 3 veces de 3, la red doméstica volvió a tener internet en menos de diez segundos, y también tras otro reinicio. Si la última orden se niega, o si el equipo se reinició dos veces o más, en la 0.3.55 no hay una solución lista y estamos preparando la corrección; no borres archivos a mano.
- **Un equipo con la 0.3.55 que comparte la VPN con una red doméstica: no le cortes la corriente mientras arranca, hasta que la red doméstica tenga internet.** Al arrancar, el equipo vuelve a activar el uso compartido. En nuestra prueba cortamos la corriente justo en ese paso: 6 veces de 6 la red doméstica se quedó después sin internet, y otro reinicio no lo recuperó. En nuestro equipo de prueba ese paso duró menos de un segundo, así que un corte de corriente rara vez coincide con él; en un equipo más lento puede durar más. Si te ha ocurrido, todavía no tenemos una solución lista y estamos preparando la corrección; no borres archivos a mano.
- **La configuración nueva de todo el dispositivo de las versiones 0.3.51 a 0.3.55 se detiene en AlmaLinux 9.8** con `cloud_init_early_network_unverified`, incluso después de eliminar cloud-init: estas versiones buscan un archivo que AlmaLinux no tiene. Se detienen antes de cambiar nada y el internet normal sigue funcionando. La próxima versión lo corrige.
- En imágenes cloud de Ubuntu con cloud-init, la configuración se detiene antes de cambiar nada y muestra los comandos que desactivan cloud-init; tras un reinicio, `frivane-desktop --no-gui resume` continúa. En Debian 13, elimina antes cloud-init: [imágenes cloud](docs/users/linux/install.md#cloud-images-with-cloud-init-full-wide-only).

## Cómo funciona

<p align="center"><img src="assets/diagrams/how-it-works.es.svg" width="100%" alt="Cómo el tráfico cruza la barrera DPI: los paquetes de tu dispositivo siguen una ruta disfrazada a través de la barrera DPI hasta tu servidor; el cerebro adaptativo observa, reconoce el fallo, elige transporte, disfraza, conecta y recuerda."></p>

1. **Instala.** `aegis-provision` o la aplicación Mac se conecta a tu servidor por SSH, comprueba la clave del servidor que has confirmado y el sistema operativo e instala un paquete de servidor firmado. El servidor crea su propia autoridad de certificación y registro de dispositivos.
2. **Invita.** Cada dispositivo recibe una invitación de un solo uso y un perfil. Genera su clave privada localmente y fija el resumen SHA-256 del perfil. Si el perfil deja de coincidir con ese valor, lo rechaza.
3. **Conecta.** El cliente abre una conexión externa TLS o QUIC con el nodo. Dentro de ella, el dispositivo y el nodo se autentican mutuamente en una segunda sesión TLS. Antes de reenviar datos, el nodo comprueba la autorización del dispositivo y el destino.
4. **Adapta.** Brain registra el resultado de cada intento y ordena las rutas que permite el perfil.

### Brain: cómo se elige una ruta

Brain es el componente del cliente que toma decisiones. Se ejecuta en tu dispositivo; el nodo de retransmisión no tiene Brain y lo que aprende no se envía a ningún servicio del proyecto. No ve directamente el equipo que bloquea la conexión. Trabaja con lo que el cliente puede medir en sus propias conexiones.

**Qué mide.** Si un intento conecta, agota el tiempo de espera, se rechaza o se corta; en qué etapa falla; cuántos bytes circulan en cada sentido; cuánto tarda en abrirse. Con conmutación entre canales y sin moldeado de tráfico, también detecta si las comprobaciones de actividad de una conexión HTTP/2 abierta dejan de recibir respuesta o se vuelven lentas.

**Qué decide.** Depende de la configuración del cliente:

| Configuración | Qué controla Brain | Cuándo se activa |
| --- | --- | --- |
| Dispositivo registrado con dos o más canales. Un servidor propio nuevo ofrece QUIC y HTTP/2. | Qué canal prueba primero cada sesión. Un canal que falla descansa 5 segundos; cada fallo posterior duplica la pausa, hasta 5 minutos. En Linux, los fallos simultáneos de varias conexiones cuentan como uno. Al terminar la pausa, una sesión prueba el canal mientras las demás siguen usando el que funciona. En Linux y macOS esta información se guarda por separado para cada red de acceso; por defecto no se reutiliza tras reiniciar. | Por defecto |
| Perfil de retransmisión con token compartido y varios transportes | El orden de los transportes configurados. Se mantiene el orden inicial hasta que uno acumule al menos ocho resultados, salvo que cargues datos externos de calibración o actives `recent_routes`. | Por defecto (`adaptive_transport`) |
| Modos `direct` y `auto` | El orden de las estrategias de conexión, según éxito, demora y fallos recientes, con una bonificación para las menos probadas. Por defecto, aproximadamente una de cada diez elecciones es aleatoria. | Siempre en estos modos |
| Perfil híbrido Geneva | Si una conexión IPv4 TCP va directamente o pasa por el nodo. Un fallo que parece interferencia envía las siguientes conexiones a ese destino por el nodo durante un periodo que aumenta si se repite. | Solo al seleccionar ese perfil |

**Qué no decide.** Brain no añade servidores, transportes ni destinos, ni cambia claves, certificados o reglas de confianza. En modo de retransmisión no puede enviar tráfico fuera del túnel: si no se abre ningún canal, la conexión se cierra. En un conjunto de canales, un fallo de certificado, Encrypted ClientHello (ECH) o identidad detiene el intento y nunca justifica probar otro canal. Los datos ya enviados en una sesión establecida no se vuelven a enviar en una nueva.

**Qué no puede saber.** En modo de retransmisión el cliente ve que un intento ha fallado, cuándo y cuántos datos han circulado. No identifica quién envió un reinicio de conexión. En las compilaciones de Linux con captura de paquetes, el modo directo también estima su origen a partir del TTL. Es una estimación.

**Cuándo no tiene nada que elegir.** Un perfil con un solo canal no deja elección. Con `adaptive_transport = false` se mantiene el orden configurado de los transportes, salvo que cargues datos externos de calibración o actives `recent_routes`. El historial de rutas permanece en memoria a menos que actives `persist_state` para `direct` o `auto`. La memoria de canales en disco guarda números de canal y una clave de red con sal, sin direcciones. Dos estimadores experimentales (`recent_routes` y `endpoint_bandit`) permanecen desactivados salvo que un perfil los active.

Reglas de decisión y código: [Brain](aegis-core/src/brain/README.md) · [conjunto de canales](docs/transports/carrier-pool.md)

### Modo de retransmisión y modo directo

| | Retransmisión | Directo |
| --- | --- | --- |
| Uso | Todos los dispositivos registrados | Se selecciona explícitamente; no necesita un nodo |
| Conexión | Del dispositivo al nodo y del nodo al destino | Del dispositivo al destino |
| Cifrado que añade Frivane | Entre el dispositivo y el nodo | Ninguno. Solo el cifrado propio de la aplicación, como HTTPS, protege el contenido. |
| Visible para la red de acceso | Dirección del nodo o de la CDN, tamaños de paquetes y tiempos | Dirección de destino, tamaños de paquetes y tiempos |
| Cómo trata el DPI | Cambia el canal de la conexión cifrada | Cambia la forma de enviar los primeros paquetes de una conexión |

`auto` empieza en modo directo y puede pasar una conexión que este no consigue establecer a un nodo configurado. Si no hay ninguno disponible, esa conexión se bloquea.

## Tecnología

| Capa | Implementación | Por defecto u opcional |
| --- | --- | --- |
| Entorno de ejecución | Rust, Tokio | Siempre |
| Sesión del dispositivo al nodo | TLS 1.3 con certificados en ambos extremos (rustls), dentro de la conexión externa. El intercambio de claves es híbrido poscuántico X25519MLKEM768; los certificados y sus firmas siguen siendo clásicos. | Por defecto para dispositivos registrados |
| TLS externo | ClientHello de tipo Chrome sobre AWS-LC (familia BoringSSL) | Por defecto en las compilaciones de Linux publicadas y en el túnel de macOS. Una compilación básica desde el código fuente usa rustls. |
| Encrypted ClientHello | RFC 9849 con configuración fijada; si un ECH obligatorio no se acepta, la conexión termina | Opcional |
| Entrada local | SOCKS5; TUN de Linux con TCP/IP en espacio de usuario (smoltcp) y protección nftables; túnel de paquetes de macOS (NetworkExtension) | SOCKS5 o túnel del sistema, según el perfil |
| Paquetes del servidor propio | Firmados con Ed25519, para x86_64 y aarch64 | Siempre |

La opción de tipo Chrome se refiere al ClientHello. Frivane no afirma que toda la sesión parezca la de un navegador.

| Transporte | Qué lleva | Por defecto u opcional |
| --- | --- | --- |
| QUIC para dispositivos registrados (HTTP/3 CONNECT) | TCP y UDP de dispositivos registrados | Primera opción de un servidor propio nuevo, con HTTP/2 como alternativa |
| gRPC sobre HTTP/2, `grpc_stream` | TCP | Por defecto para dispositivos registrados; segundo en el orden predeterminado de los perfiles con token compartido |
| gRPC sobre HTTP/2, `grpc_datagram` | UDP de aplicaciones sin usar UDP en la red de acceso. Las pérdidas se convierten en demora porque el flujo garantiza la entrega. | Por defecto para perfiles registrados con UDP |
| gRPC a través de CDN | TCP, entrando por un nodo de CDN que tú configuras | Opcional |
| WebSocket sobre HTTP/2 (RFC 8441), `https_ws` | TCP | Primero en el orden predeterminado de los perfiles con token compartido; opcional para dispositivos registrados |
| MASQUE CONNECT-UDP, `masque_derived` | UDP y TCP de perfiles con token compartido | Último en el orden predeterminado de los perfiles con token compartido; los perfiles registrados lo rechazan |
| Puente HTTPS propio, respuesta web propia | Sesiones registradas a través de un sitio que tú controlas | Opcional |
| WebRTC DataChannel | Un flujo de bytes; necesita señalización privada | Opcional, función de compilación independiente |
| Estrategias de paquetes Geneva | IPv4 TCP en Linux | Opcional |
| Moldeado de tráfico y once métodos de investigación | Descritos individualmente en la matriz de investigación | Opcionales, desactivados por defecto |

[Protocolos y transportes](docs/transports/README.md) · [límites de los perfiles](docs/architecture/profile-limits.md) · [métodos de investigación](docs/research/implementation-and-composition.md)

## Modelo de amenazas

| Quién | Qué ve en modo de retransmisión | Qué hace Frivane | Qué no hace Frivane |
| --- | --- | --- | --- |
| Red de acceso, DPI | Dirección del nodo o de la CDN, nombre externo del servidor salvo que ECH lo oculte, tamaños de paquetes y tiempos. También todo tráfico que no pase por Frivane, incluido el DNS de las aplicaciones que no lo usan | Cifra el contenido y los destinos del tráfico que lleva entre dispositivo y nodo; ofrece varios canales | No oculta la dirección del nodo, los tamaños ni los tiempos, ni garantiza que algún canal logre pasar o que no haya fugas DNS. |
| Nodo de CDN, si lo usas | Tu dirección, el nombre del servidor y el volumen de tráfico; el TLS externo termina allí | Mantiene una sesión TLS interna entre el dispositivo registrado y el nodo de retransmisión que la CDN no puede leer | No protege del mismo modo los perfiles antiguos con token compartido |
| Tu nodo y su proveedor de alojamiento | Destinos y tiempos, **y el contenido de cualquier aplicación sin cifrado propio de extremo a extremo** | Exige autorización del dispositivo y aplica una política de destinos que por defecto rechaza direcciones privadas, locales y de metadatos de la nube | No te hace anónimo frente al nodo |
| Quien tenga un dispositivo perdido | Las claves de ese dispositivo | Permite revocar el dispositivo | No protege contra programas maliciosos ni contra un administrador del propio dispositivo |
| Sondeos de red contra el nodo | Una respuesta sin autenticar | Responde con un señuelo; las sesiones registradas necesitan un certificado de dispositivo | No lo hace pasar por un sitio web corriente. Un servidor con autoridad de certificación privada se diferencia de un sitio público. |

El modo directo no añade cifrado y muestra el destino a la red de acceso. Frivane no es un sistema de anonimato. Modelo completo: [modelo de amenazas](docs/security/22-threat-model.md).

## Tu propio servidor

Tu servidor es el punto de encuentro de los dispositivos que invitas. No necesitas crear una cuenta del proyecto ni depender de un servicio central.

### Requisitos del servidor

Estos requisitos corresponden a la aplicación **Own Server** y al instalador `aegis-provision`.

| Elemento | Requisito |
| --- | --- |
| Sistema operativo | Ubuntu **22.04, 24.04 o 26.04**, o Debian **12 o 13**. Se rechazan otras versiones, incluidas Ubuntu 20.04/25.10 y Debian 11, testing y sid. |
| Procesador | Intel/AMD de 64 bits (`x86_64`/`amd64`) o ARM (`aarch64`/`arm64`). |
| Memoria | Recomendamos **1 GB de RAM**. |
| Disco | Al menos **1 GiB libre en el sistema de archivos raíz `/`**, para el programa, los certificados, la lista de dispositivos y los registros. |
| Acceso | SSH como `root` o con un usuario autorizado para ejecutar `sudo`. Con clave SSH, necesita sudo sin contraseña. Si inicias sesión con contraseña, sudo usa esa misma contraseña; no hay un campo aparte para la de sudo. |
| Software ya instalado | `openssl`, `python3` y **systemd**. Se rechazan los contenedores sin systemd. Si el servidor ya tiene un cortafuegos, instala `nftables` con el gestor de paquetes del sistema antes de configurarlo si falta. |
| Red | Una **dirección IPv4 accesible**, o un nombre que resuelva a una. Este instalador no admite servidores que solo tengan IPv6. |
| Puertos públicos | **TCP 443**, **UDP 443 si usas QUIC** y el puerto TCP de SSH (22 por defecto). Ábrelos también en el cortafuegos del panel de alojamiento. En un servidor nuevo, los puertos 443 y 9445 deben estar libres; SSH debe usar otro puerto. |
| Puerto privado | **TCP 9445 solo en loopback**, para emitir certificados. No lo abras a internet en una instalación nueva. |

Los servidores instalados con el antiguo puerto público de registro conservan esa configuración hasta una migración explícita. Consulta la [guía Own Server](docs/clients/own-server-user-guide.md#what-to-prepare) antes de cambiar su cortafuegos.

### Instala tu servidor paso a paso

**1. Prepara el VPS y el acceso SSH.** Alquila un VPS que cumpla la tabla. Ten a mano su dirección, el usuario SSH y la clave privada SSH o la contraseña de acceso. Conserva el acceso a la consola del proveedor en el navegador; suele llamarse **Console**, **VNC console** o **Serial console** en el panel del VPS.

Usa esa consola para consultar la huella de la clave SSH del servidor:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Guarda el valor `SHA256:…`. Si esa clave no existe, comprueba `ssh_host_ecdsa_key.pub` o `ssh_host_rsa_key.pub` en el mismo directorio. Compara el valor con el instalador, carácter por carácter: identifica tu servidor. [Guía de la huella](docs/clients/own-server-user-guide.md#the-server-key-fingerprint)

**2. Obtén el paquete firmado de Own Server.** Descarga `Frivane-macOS-75.zip` de la [versión v0.3.55](https://github.com/Frivane/frivane/releases/tag/v0.3.55). Contiene los paquetes de servidor Linux para ambas arquitecturas y su clave pública de firma en `Frivane.app/Contents/Resources/`. Son los mismos paquetes que usa la aplicación Mac. Los paquetes de servidor `.deb` y `.rpm` separados usan otro instalador; no son archivos de entrada para `aegis-provision`.

Para usar la línea de comandos en Linux o macOS, [compila `aegis-provision`](#compilar-desde-el-código-fuente) y añade su directorio al `PATH`. Crea un directorio privado nuevo en tu ordenador y extrae solo los paquetes y la clave pública del archivo descargado. Si falta `unzip`, como en las imágenes cloud de Ubuntu, instálalo antes con `sudo apt-get install unzip`:

```sh
umask 077
PRIVATE="$HOME/frivane-server"
mkdir "$PRIVATE"
unzip -j Frivane-macOS-75.zip \
  'Frivane.app/Contents/Resources/own-server-*.aegis' \
  'Frivane.app/Contents/Resources/own-server.pub' -d "$PRIVATE/packages"
```

La clave pública sirve para comprobar firmas, no para firmar certificados. Antes de subir el paquete, el instalador comprueba su firma con la política de claves de publicación incorporada. [Confianza en los paquetes](aegis-own-server-policy/README.md)

**3. Instala desde tu ordenador.** Sustituye la dirección, el usuario, la ruta de la clave y la huella del ejemplo. Este ejemplo instala el modo predeterminado para todo el dispositivo, `full-wide-tun`, al que se unen la aplicación para Mac, la aplicación para Android y Linux Desktop. Un servidor nuevo ofrece primero QUIC, con HTTP/2 sobre TCP como alternativa:

```sh
aegis-provision install --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package "$PRIVATE/packages/own-server-x86_64.aegis" \
  --pubkey "$PRIVATE/packages/own-server.pub" \
  --device-id laptop-a --out-dir "$PRIVATE/first-device"
```

**Solo un proxy para un programa:** añade `--product-mode socks-only` al mismo comando (y `--carriers tcp-only` si UDP 443 no llega al servidor). Ese servidor solo sirve al cliente SOCKS5 de línea de comandos de Linux; Linux Desktop, la aplicación para Mac y los teléfonos no se conectan a él.

| Parámetro | Significado |
| --- | --- |
| `--host` | Dirección IPv4 o nombre de tu servidor, sin puerto. |
| `--user` | Usuario SSH con acceso root o sudo. |
| `--identity-file` | Ruta absoluta de tu clave privada SSH, no del archivo `.pub`. Para acceder con contraseña, sustitúyelo por `--password-file` con la ruta de un archivo privado que la contenga; una clave cifrada también necesita `--passphrase-file`. |
| `--fingerprint` | Huella de la clave SSH del servidor consultada en la consola del proveedor. |
| `--state-dir` | Directorio local donde el instalador guarda la huella verificada para futuras conexiones. |
| `--package` | Paquete firmado de Own Server: usa `own-server-aarch64.aegis` para un VPS ARM. |
| `--pubkey` | Clave pública de firma del paquete, `own-server.pub`. |
| `--device-id` | Identificador único de este dispositivo; guárdalo para el registro y la revocación. |
| `--product-mode` | Omítelo para usar el modo predeterminado `full-wide-tun`: un túnel para todo el dispositivo que usan la aplicación para Mac, la aplicación para Android, Linux Desktop y el cliente de sistema de Linux. `socks-only` es un proxy para programas concretos mediante el cliente de línea de comandos de Linux. El servidor conserva el modo con el que se instaló. |
| `--carriers` | `tcp-only` para HTTP/2 sobre TCP; `quic` ofrece primero QUIC y HTTP/2 como alternativa, y necesita UDP 443. Omítelo en un servidor nuevo para ofrecer QUIC por defecto. La aplicación para Mac 0.3.52 se une a un servidor que ofrece QUIC. |
| `--out-dir` | Directorio local nuevo para `bundle/`, los archivos privados `invitation` y `device.aegis-invite` y `result.json` de este dispositivo. |

SSH usa el puerto 22 por defecto; añade `--port` para indicar otro. Detente si un comando devuelve un error. Al terminar, el servidor tendrá su propia autoridad de certificación y registro de dispositivos. Acepta la primera invitación en tu dispositivo como en el [paso 3 de abajo](#invita-a-otra-persona): las aplicaciones y Linux Desktop usan `first-device/device.aegis-invite`; el cliente de línea de comandos de Linux usa `bundle/` e `invitation`. Para el cliente de sistema de Linux sin ventana, consulta la [guía de instalación de Linux](docs/users/linux/install.md).

> **La aplicación para Mac 0.3.51 no admitía QUIC.** Se negaba a unirse a un servidor que lo ofreciera, con el código `enroll_profile_refused`. La aplicación para Mac 0.3.52 sí se une a ese servidor: actualiza la aplicación antes de unirte. Elige **TCP only (no QUIC)** («Solo TCP (sin QUIC)») o `--carriers tcp-only` solo si UDP 443 no llega a tu servidor. Actualizar un servidor ya instalado no cambia este ajuste.

**En un Mac, puedes usar la aplicación.** Descomprime `Frivane-macOS-75.zip`, mueve la aplicación a Aplicaciones y abre **Own Server…**. Introduce la dirección y las credenciales SSH, marca **TCP only (no QUIC)** («Solo TCP (sin QUIC)») solo si UDP 443 no llega al servidor, pulsa **Install server**, compara la huella con la consola del proveedor y confirma **This is my server**. La aplicación incluye ambos paquetes firmados, elige la arquitectura correcta y registra este Mac después de instalar el servidor. Completa las solicitudes de permiso de macOS y elige **Connect**. [Guía Own Server](docs/clients/own-server-user-guide.md)

### Invita a otra persona

**1. Emite una invitación por dispositivo.** Conserva las credenciales SSH del servidor para ti. Desde la línea de comandos, reutiliza el paquete, la huella verificada y el acceso SSH, elige otro identificador y directorio de salida y ejecuta:

```sh
aegis-provision invite --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package "$PRIVATE/packages/own-server-x86_64.aegis" \
  --pubkey "$PRIVATE/packages/own-server.pub" \
  --device-id phone-b --out-dir "$PRIVATE/phone-b"
```

Los parámetros tienen el mismo significado que antes. `invite` reutiliza el servidor instalado. Mantén su modo de producto y sus canales; las actualizaciones normales no cambian el perfil instalado. El ejemplo sirve para un servidor en el modo predeterminado `full-wide-tun`. Para un servidor `socks-only`, añade aquí también `--product-mode socks-only`; esa invitación solo sirve para el cliente de línea de comandos de Linux.

En un Mac, abre **Own Server… → Invite a device**, vuelve a introducir el acceso SSH y guarda la invitación. La aplicación escribe un archivo privado `.aegis-invite` en Descargas y muestra dónde está.

**2. Envíala en privado.** Entrega la invitación en persona o por un canal cifrado en el que puedas verificar con quién hablas. Para el registro por CLI, envía la carpeta `bundle/`, el archivo `invitation` y el identificador de ese dispositivo; para una aplicación, envía el archivo o enlace de invitación creado para ella. Cada invitación funciona **una sola vez, durante 24 horas**. Si caduca, emite otra. Conserva las credenciales del servidor y las claves de la autoridad de certificación.

**3. La persona invitada la acepta en su dispositivo.**

| Dispositivo | Pasos |
| --- | --- |
| Linux Desktop (Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8) | Instálalo con el [comando de una línea](#linux-desktop-instalación-con-un-solo-comando). Elige **Join with Invitation** y selecciona el archivo `.aegis-invite`, o ejecuta `frivane-desktop --no-gui join` en una terminal. Sigue los pasos de configuración y el reinicio que se pide, y pulsa **Connect**. Necesita un servidor `full-wide-tun`. [Guía del cliente](docs/users/client-guide.en.md) |
| Linux, SOCKS5 (línea de comandos) | Solo para un servidor `socks-only`. Instala `frivane-client` de la versión publicada y compila `aegis-provision` como se indica arriba. Guarda los archivos recibidos en un directorio privado. Ejecuta los comandos de abajo con el identificador que te haya dado el propietario. |
| macOS | Instala la aplicación publicada en Aplicaciones. Para un archivo `.aegis-invite`, elige **Join with Invitation…**, selecciona el archivo, sigue la configuración y pulsa **Connect**. La clave se crea en el Mac de la persona invitada. |
| Windows 11, x64 | Descomprime `Frivane-Windows-0.3.55-x64.zip` donde vaya a quedarse y ejecuta `aegis-tray.exe`. Elige «Unirse con una invitación…», indica el archivo, pega la línea SHA-256 del `manifest.json` del kit e instala el servicio. [Guía de Windows](docs/platforms/windows/friends-guide-es.md) |
| Android 10+, arm64 | Instala `Frivane-Android-0.3.55-r11.apk` de la versión publicada. Acepta la invitación mediante **Open file**, **Paste link** o **Scan QR**, según las opciones de la aplicación, y conecta. [Guía de uso](docs/platforms/android/user-guide.es.md) |

Ejemplo de Linux SOCKS5 para un servidor `socks-only`, en el **ordenador de la persona invitada** (`PRIVATE` es su propio directorio privado y `phone-b/` contiene los archivos recibidos):

```sh
aegis-provision enroll-local --client-bin /trusted/aegis-client \
  --bundle-dir "$PRIVATE/phone-b/bundle" \
  --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" \
  --invitation "$PRIVATE/phone-b/invitation" --device-id phone-b
aegis-client --config "$PRIVATE/client-config/client.toml"
```

Configura la aplicación que quieras usar con la dirección SOCKS5 de `client.toml` y con el usuario y la contraseña guardados en `$PRIVATE/client-identity/socks-auth.json`. El proxy rechaza las conexiones sin ellos. `aegis-client socks-credentials --config "$PRIVATE/client-config/client.toml"` muestra la dirección y las credenciales en local; no las pongas en registros ni capturas de pantalla. [Configuración de SOCKS5](docs/users/socks-only.en.md) · [Guía de registro por CLI](docs/users/self-hosted.md#2-enroll-and-connect-that-client)

**No hace falta generar certificados de dispositivo a mano.** Al aceptar la invitación, el dispositivo genera una clave privada y el servidor firma su identidad pública. La clave privada permanece en ese dispositivo. Su certificado es su pase personal de acceso. Los certificados duran **30 días de forma predeterminada**, y no pueden seguir vigentes después de que caduque la autoridad que los firma. Un servidor existente puede estar configurado con una vigencia más corta. Puede renovarse al cumplirse dos tercios de su vigencia (20 días para un certificado de 30 días). Los clientes compatibles lo renuevan automáticamente mientras funcionan o al conectar; el servidor debe ser accesible y el dispositivo debe seguir autorizado. Si el certificado ya ha caducado, pide al propietario una nueva invitación. [Reglas de los certificados](aegis-core/src/secure_channel/enrollment.rs) · [Guía de renovación](docs/users/linux/install.md)

**4. Revoca un dispositivo perdido o cancela una invitación sin usar.** Consulta primero la lista de dispositivos e invitaciones pendientes:

```sh
aegis-provision devices --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state"
```

Después revoca el identificador elegido. El mismo comando cancela una invitación que nadie ha usado todavía:

```sh
aegis-provision revoke-device --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" --device-id phone-b
```

La revocación bloquea permanentemente ese identificador e impide su renovación. Usa uno nuevo si más adelante vuelves a invitar a la persona. `aegis-provision remove --confirm-remove` elimina todo el servidor; usa `revoke-device` para retirar el acceso de un solo dispositivo. [Comandos del propietario](aegis-provision/src/lifecycle_cli.rs)

## Compilar desde el código fuente

Instala los [requisitos de compilación](docs/development/local-development.md) y la [versión fijada de Rust](rust-toolchain.toml) y ejecuta estos comandos desde la raíz del repositorio:

```sh
cargo build --locked -p aegis-client -p aegis-server -p aegis-provision --bins
cargo test --locked -p aegis-core --lib brain
cargo run --locked -p aegis-provision -- --help
```

Los ejecutables estarán en `target/debug/`; añade ese directorio al `PATH` para los ejemplos de línea de comandos. Una compilación desde el código fuente es una compilación de desarrollo, no un paquete de servidor firmado, y no incluye funciones opcionales salvo que las añadas.

| Directorio | Contenido |
| --- | --- |
| [aegis-client](aegis-client/README.md) | Cliente: entrada SOCKS5 y túnel del sistema, registro y sesiones con el nodo |
| [aegis-server](aegis-server/README.md) | Nodo de retransmisión: recepción de conexiones, autorización de dispositivos, autoridad de registro y reenvío |
| [aegis-core](aegis-core/README.md) | Protocolo común, TLS, Brain y código de investigación |
| [aegis-provision](aegis-provision/README.md) | Instalador del servidor propio: línea de comandos, biblioteca e interfaz para las aplicaciones |
| [aegis-geneva](aegis-geneva/README.md), [aegis-webrtc](aegis-webrtc/README.md), [aegis-web-carrier](aegis-web-carrier/README.md) | Estrategias de paquetes y canales opcionales |
| [tools/macos/aegis-network-extension](tools/macos/aegis-network-extension/README.md) | Aplicación macOS y túnel de paquetes |
| [packaging](packaging/README.md), [scripts](scripts/README.md) | Paquetes, servicios y scripts de compilación y pruebas |
| [docs](docs/README.md) | Guías y referencias |

El [mapa del código fuente](docs/PROJECT-MAP.md) enumera todos los crates.

## Próximos pasos

- El nombre `Frivane` en los servicios, las rutas de configuración y los demás programas.
- Bibliotecas Rust independientes: QUIC similar al de Chrome, perfiles y huellas de navegadores y estrategias de paquetes Geneva.
- Una auditoría de seguridad independiente.

## Seguridad, colaboración y licencias

- Comunica las vulnerabilidades en privado: **Security → [Report a vulnerability](https://github.com/Frivane/frivane/security/advisories/new)**. [Política de seguridad](SECURITY.md)
- [Privacidad](PRIVACY.md) · [Gobernanza](GOVERNANCE.md) · [Colaboración](CONTRIBUTING.md) · [Código de conducta](CODE_OF_CONDUCT.md)

El código del proyecto se ofrece con licencia dual [MIT](LICENSE-MIT) o [Apache 2.0](LICENSE-APACHE). La adaptación de [Geneva](https://github.com/Kkevsterrr/geneva) a Rust reconoce la autoría de University of Maryland College Park (2020) bajo [BSD-3-Clause](packaging/licenses/geneva/LICENSE). Avisos de terceros: [NOTICE](NOTICE), [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
