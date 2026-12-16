# Frivane para Windows: guía breve

Frivane funciona en Windows 11 x64. El kit estándar usa el controlador de red
Wintun, firmado por Microsoft: no hace falta tocar Secure Boot ni el modo de
prueba. Windows 10 no es compatible. El kit estándar no se ha comprobado en
Windows 11 ARM64.

Hay un segundo kit con el controlador propio de Frivane. Solo funciona en el modo
de prueba de Windows, que usted activa por su cuenta. Lo que eso le cuesta y cómo
deshacerlo está en la sección «Controlador propio (modo de prueba)». Si no está
seguro, use el kit estándar.

El kit estándar se comprobó el 15 de diciembre de 2026 en Windows 11 x64 con
Secure Boot activado. El controlador propio se comprobó en modo de prueba: el
11 de diciembre en Windows 11 ARM64 y el 15 de diciembre en Windows 11 x64. Lo
que no se comprobó aparece al final.

## Unirse con una invitación

1. Reciba la carpeta del kit, la línea SHA-256 de su archivo `manifest.json` y
   su archivo personal `.aegis-invite`. Pida la línea en un mensaje aparte a
   alguien de confianza. La invitación sirve una sola vez: no se la reenvíe a nadie.
2. Ponga la carpeta del kit en un lugar donde vaya a quedarse y ejecute desde
   ella `aegis-tray.exe`. El icono de Frivane aparece junto al reloj, a veces
   bajo la flecha.
   Los programas de Frivane no están firmados, así que Windows SmartScreen puede
   avisar de un editor desconocido. Si la línea SHA-256 coincide con la que le
   enviaron, pulse «Más información» → «Ejecutar de todas formas».
3. En el menú del icono, elija «Unirse con una invitación…», indique el archivo
   y permita la solicitud de Windows.
4. En la ventana que se abre, pegue el SHA-256, pulse «Instalar el servicio…» y
   permita la segunda solicitud. Tras «El servicio de Frivane está instalado e
   iniciado», el tráfico pasa por el túnel.
5. Si la ventana propone eliminar la invitación usada, acepte.

El túnel y el icono vuelven solos después de reiniciar. Si el icono se cerró sin
que usted lo pidiera, vuelve en menos de un minuto. Para quitar el inicio
automático, use la opción del menú «Iniciar con Windows». No mueva la carpeta
del kit: el icono se inicia desde ella.

## Qué muestra el icono

| Texto | Qué significa |
|---|---|
| Conectado | El servidor respondió hace poco a su ordenador. |
| Sin conexión con el servidor | La red está cerrada y Frivane se reconecta solo. Si dura mucho, pregunte a quien le dio la invitación: el servidor está apagado o su dispositivo fue revocado. |
| Dispositivo revocado | El servidor rechazó este ordenador. La red está cerrada. Necesita una nueva invitación. |
| Sin red | Compruebe la Wi-Fi o el cable. |
| Desconectado | Usted apagó el túnel y el tráfico va directo. |
| Error — servicio detenido | No hay túnel y la red puede estar cerrada. Pulse «Conectar». |
| Sin instalar | No hay servicio. |

Con estos errores, el tráfico no sale fuera del túnel. Si necesita internet
normal sin Frivane, elija «Desconectar».

«Salir de Frivane» cierra solo el icono y el túnel sigue funcionando. Frivane le
avisará de ello. Para recuperar el icono, vuelva a abrir `aegis-tray.exe`.

Mientras Frivane está activado, este ordenador no llega a los dispositivos de
su red doméstica, como una impresora, carpetas compartidas, un televisor u otro
ordenador: Frivane no envía ese tráfico por el túnel ni lo deja salir fuera de
él. Para usarlos, elija «Desconectar».

## Servidor propio

En el menú «Servidor propio…», escriba la dirección, el puerto SSH, el usuario y
la contraseña. Compare la huella completa de la clave con la consola del
proveedor de alojamiento y solo después pulse «Es mi servidor».
Tras la instalación, pulse «Conectar este PC…» y después «Instalar el servicio…».
En esa misma ventana se emiten invitaciones, se ven los dispositivos y se
revocan.

No se puede administrar el servidor con Frivane activado: el ordenador sale a la
red a través de ese mismo servidor. Primero «Desconectar», luego la acción y
luego «Conectar».
Más detalles en [la descripción de la aplicación](tray-app-ru.md) (en ruso).

## Actualizar, cambiar el perfil, desinstalar

Todo esto está en el menú del icono. Windows pedirá permiso cada vez.

- **Actualizar…** Descomprima el kit nuevo en un lugar donde vaya a quedarse,
  copie la línea SHA-256 que le enviaron y elija el archivo `manifest.json` de
  la carpeta nueva. Frivane compara el kit con la línea del portapapeles. El
  perfil se conserva.
- **Cambiar perfil…** Necesita un archivo con una nueva invitación. Mientras se
  hace el cambio, internet funciona directo, sin Frivane.
- **Desinstalar…** Frivane pedirá confirmación. Después de desinstalar, internet
  va directo. En el disco quedan los ajustes y la clave de este ordenador:
  `C:\ProgramData\AEGIS-v…`, `AEGIS-Identity`, `AEGIS-OwnServer` y
  `%LOCALAPPDATA%\AEGIS-Join`. No envíe la clave a nadie.

## Controlador propio (modo de prueba)

Esta sección solo es para quien eligió el kit con el controlador propio de
Frivane. Microsoft no ha firmado este controlador. Windows solo lo carga en modo
de prueba y solo si usted confía en el certificado con el que está firmado. Los
dos pasos los da usted: Frivane no cambia la configuración de arranque ni añade
certificados.

**Lo que le cuesta**

- Tendrá que desactivar Secure Boot. Sin Secure Boot y en modo de prueba,
  Windows carga cualquier controlador con firma de prueba, también uno malicioso.
- Durante la instalación añade a los de confianza el certificado «Frivane
  test-mode driver». Mientras esté ahí, su ordenador confía en cualquier
  programa o controlador firmado con la clave de ese certificado. Solo el autor de Frivane tiene la clave. Si alguien
  la roba, su ordenador también confiará en lo que firme el ladrón. El
  certificado no puede emitir otros certificados ni suplantar sitios web: solo
  sirve para firmar programas.
- BitLocker o «Cifrado de dispositivo» puede pedir la clave de recuperación en
  el siguiente arranque. Búsquela antes. Si inicia sesión en Windows con una
  cuenta Microsoft, la clave está en la página aka.ms/myrecoverykey.
- Algunos juegos con antitrampas, programas de protección de vídeo y apps
  bancarias no funcionan sin Secure Boot o en modo de prueba.
- En una esquina de la pantalla aparece «Modo de prueba».

**Cómo activarlo**

1. Si BitLocker está activado, suspenda la protección: «Panel de control» →
   «Cifrado de unidad BitLocker» → «Suspender protección».
2. Desactive Secure Boot. Abra «Configuración» → «Sistema» → «Recuperación» y,
   junto a «Inicio avanzado», pulse «Reiniciar ahora». Después elija
   «Solucionar problemas» → «Opciones avanzadas» → «Configuración de firmware
   UEFI» y desactive Secure Boot. La opción se llama distinto según el fabricante.
3. Inicie sesión en Windows y abra «Terminal (administrador)». Ejecute
   `bcdedit /set testsigning on` y reinicie el ordenador. Con Secure Boot
   activado, Windows rechaza este comando.
4. Descargue `frivane-test-mode-driver.cer` de la página de la versión. Ejecute
   `certutil -dump frivane-test-mode-driver.cer` y compare la línea con
   el hash sha1 con la huella publicada en la página de la versión, junto a
   la descarga. Si no coincide,
   deténgase.
5. En el mismo terminal ejecute
   `certutil -addstore Root frivane-test-mode-driver.cer` y
   `certutil -addstore TrustedPublisher frivane-test-mode-driver.cer`.
6. Después instale Frivane como siempre, según «Unirse con una invitación».
7. En cuanto el servicio esté instalado (el icono se lo recordará), quite el
   certificado de los de confianza. En el mismo terminal ejecute
   `certutil -delstore TrustedPublisher <huella>` y
   `certutil -delstore Root <huella>`, donde `<huella>` es el mismo hash sha1
   que comparó en el paso 4. El controlador ya está instalado y sigue
   funcionando, también después de reiniciar.

Antes de una actualización que traiga un controlador nuevo, vuelva a añadir el
certificado (paso 5) y quítelo después (paso 7). Sin el certificado, Frivane se niega a
instalar el controlador nuevo antes de detener el servicio: el túnel y la versión
anterior siguen funcionando.

Si el modo de prueba está desactivado, Frivane se niega a instalar este kit y no
cambia nada. No pasa a Wintun por su cuenta: para Wintun hace falta el kit
estándar.

**Cómo deshacerlo todo**

1. Desinstale Frivane: en el menú del icono elija «Desinstalar…». El icono
   preguntará si quitar también de los de confianza el certificado «Frivane
   test-mode driver»: acepte.
2. Si el certificado sigue entre los de confianza, quítelo.
   `certutil -dump frivane-test-mode-driver.cer` muestra la huella (la línea
   con el hash sha1). Ejecute `certutil -delstore TrustedPublisher <huella>` y
   `certutil -delstore Root <huella>`.
3. Ejecute `bcdedit /set testsigning off` y reinicie el ordenador.
4. Vuelva a activar Secure Boot en la configuración del firmware, como en el
   paso 2. Si suspendió BitLocker, reanude la protección.

## Si algo no salió bien

| Mensaje | Qué hacer |
|---|---|
| No se concedieron permisos de administrador | No cambió nada. Repita y permita la solicitud. |
| La invitación está dañada, o fue modificada | Pida una nueva. |
| Frivane ya está instalado en este PC | La invitación sigue intacta. Elija «Cambiar perfil…». |
| No se pudo conectar con el servidor (`connect_failed`) | Compruebe la dirección y el puerto. Si Frivane está activado, desactívelo primero. |

La opción «Información de soporte» copia un informe sin direcciones, claves ni
invitaciones. Puede enviarlo a quien le ayuda.

## No comprobado

Un ordenador normal x64 fuera de una máquina virtual; Windows 11 ARM64 con el kit
estándar; la suspensión normal del portátil (solo se comprobó la hibernación); el
paso entre redes Wi-Fi (se comprobaron el cambio de dirección y la vuelta a
DHCP); la renovación del certificado del dispositivo; la introducción de la
contraseña de administrador desde una cuenta estándar. Windows 10 no es
compatible y no se comprobó.
