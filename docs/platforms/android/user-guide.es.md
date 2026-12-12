# Frivane para Android

Esta guía es para quien ha recibido una invitación para usar Frivane en un
teléfono Android. El archivo de la versión se llama
`Frivane-Android-<versión>-r<número>.apk`. Hasta la 0.3.51 inclusive, el
archivo de la misma aplicación se llamaba `AEGIS-Android-…`.

[English](user-guide.md) · [Русский](user-guide.ru.md) · [Español](user-guide.es.md)

## Qué necesitas

- Un teléfono con Android 10 o posterior y un procesador ARM de 64 bits
  (arm64).
- `Frivane-Android-….apk` y `SHA256SUMS-macos-android` de la misma
  [versión publicada](https://github.com/Frivane/frivane/releases).
- Una invitación del propietario del servidor: un archivo, un enlace o un
  código QR, entregado en privado.

## Comprueba el APK

En el ordenador donde descargaste la versión, compara el APK con
`SHA256SUMS-macos-android` de esa misma versión. En la carpeta que contiene
el APK:

```sh
shasum -a 256 Frivane-Android-*.apk
```

En Linux, la misma comprobación es:

```sh
sha256sum Frivane-Android-*.apk
```

Abre `SHA256SUMS-macos-android` y busca la línea que nombra
`Frivane-Android-….apk`. Instala el APK cuando el hash de 64
caracteres de esa línea y el hash que imprimió el comando sean iguales. Si
difieren, descarga el APK otra vez de la misma versión y repite la
comprobación.

El hash identifica el archivo en la lista de la versión. Mantén activada la
comprobación de firma de Android cuando el teléfono instale la aplicación.
La misma regla está en
[Verifica las descargas](../../../README.es.md#verifica-las-descargas).

Copia ese APK al teléfono.

## Instalación

Abre el APK en el teléfono. Android te pide que permitas a la aplicación
con la que abriste el archivo —el navegador o Archivos— instalar una
aplicación desde ese origen. Es el permiso que suele llamarse orígenes
desconocidos. Vale para esa aplicación, de modo que se pueda instalar el
APK de la versión. Acéptalo, vuelve a la pantalla de instalación y
confírmala.

## Acepta la invitación

La invitación funciona una sola vez, y solo durante 24 horas desde el
momento en que el propietario la creó. Cuando ya se ha usado, o pasadas
esas 24 horas, pide otra al propietario.

En la aplicación, usa la acción que corresponda a lo que recibiste. Esta
versión ofrece estas acciones:

- **Open file** — elige el archivo de invitación.
- **Paste link** — pega el enlace de invitación.
- **Scan QR** — escanea el código QR de la invitación.

Si otra aplicación o un sitio web abrió el enlace, Frivane muestra primero
el nombre del servidor y la huella de su certificado. Acepta solo una
invitación que esperabas y compara la huella con el propietario. Después,
la VPN no se inicia sola: pulsa **Connect**. Abre el archivo de invitación
desde Frivane.

El teléfono crea su propia clave al aceptar la invitación y la guarda en
el Android Keystore. La clave se queda en este teléfono. No reenvíes la
invitación.

## Permite la VPN

Frivane usa la VPN del sistema de Android. Al conectar, Android te pide que
permitas una conexión VPN para esta aplicación, si ese permiso aún no está
concedido. Acéptalo. El teléfono puede entonces enviar su tráfico por el
túnel.

## Conectar y desconectar

Pulsa **Connect** para iniciar el túnel. Pulsa **Disconnect** para
detenerlo. Después de desconectar, el teléfono vuelve a usar su conexión
normal.

Si el servidor no responde, la VPN no se cierra. La pantalla muestra **Sin
conexión**, el tráfico no sale fuera de la VPN y la aplicación sigue
intentándolo. Para usar internet sin la VPN, pulsa **Disconnect**.

## Conectado, pero los sitios no abren

El acceso del teléfono es un certificado. Por defecto dura 30 días. El
propietario de un servidor ya instalado puede elegir una duración más
corta. Un certificado no puede durar más que la autoridad de firma del
servidor.

La renovación corresponde después de dos tercios de esa duración: 20 días
si el certificado dura 30. La aplicación lo renueva por sí misma mientras
está en marcha, o al conectar. La renovación necesita que el servidor sea
accesible y que el propietario siga autorizando este dispositivo.

Si la aplicación está conectada y los sitios siguen sin abrir, pulsa
**Disconnect** y después **Connect**. Un certificado que aún es válido se
renueva en esa conexión.

Un certificado que ya ha caducado se sustituye con una invitación nueva del
propietario del servidor. Acéptala con **Open file**, **Paste link** o
**Scan QR**.

## Quitar la aplicación

Quita la aplicación del teléfono como cualquier otra: desde la pantalla de
inicio o desde la lista de aplicaciones en Ajustes. El permiso de VPN se
quita con la aplicación.

El servidor conserva el dispositivo en su lista hasta que el propietario lo
revoca. Cuando este teléfono deba perder el acceso, pide al propietario que
revoque ese dispositivo.

Sección superior: [Android](README.md).
