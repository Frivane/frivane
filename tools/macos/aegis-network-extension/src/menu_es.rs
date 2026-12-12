//! Spanish phrases for the macOS menu and the Own Server window.
//!
//! English is the key. Russian stays at the call to `tr`. When the
//! first preferred system language is Spanish, `tr` returns the phrase
//! here, and an unknown phrase falls back to English. The table is one
//! entry per line; rustfmt is skipped on the table only, so wrapping
//! does not turn the list into a longer file.

#[rustfmt::skip]
pub(crate) static EN_ES: &[(&str, &str)] = &[
    ("A file with today's name is already on the Desktop. Frivane did not overwrite it.", "Ya hay un archivo con el nombre de hoy en el Escritorio. Frivane no lo sobrescribió."),
    ("A newer or equal version of the Frivane network extension is already installed. Install the newest Frivane app and try again.", "Ya hay instalada una versión igual o más reciente de la extensión de red de Frivane. Instale la aplicación Frivane más reciente e inténtelo de nuevo."),
    ("A password or a private key is required.", "Hace falta una contraseña o una clave privada."),
    ("A saved SSH host key is required.", "Se requiere una clave de servidor SSH guardada."),
    ("Add the Frivane VPN configuration", "Añada la configuración VPN de Frivane"),
    ("Adding the VPN configuration…", "Añadiendo la configuración VPN…"),
    ("Allow Frivane in System Settings", "Permita Frivane en Ajustes del Sistema"),
    ("Allow Frivane in System Settings > General > Login Items & Extensions, then try again.", "Permita Frivane en Ajustes del Sistema > General > Ítems de inicio y extensiones, e inténtelo de nuevo."),
    ("Blocked by leak guard (connection is taking too long)", "Bloqueado por la protección ante fugas (la conexión tarda demasiado)"),
    ("Blocked by leak guard (reconnecting)", "Bloqueado por la protección ante fugas (reconectando)"),
    ("Cancel", "Cancelar"),
    ("Certificate expired: ask for a new invitation", "Certificado caducado: pida una invitación nueva"),
    ("Certificate expired: traffic blocked", "Certificado caducado: tráfico bloqueado"),
    ("Certificate renewing", "Renovando el certificado"),
    ("Certificate: not checked yet", "Certificado: aún no comprobado"),
    ("Certificate: not valid yet; check the Mac's date and time", "Certificado: aún no es válido; compruebe la fecha y la hora del Mac"),
    ("Certificate: renewal pending; Connect retries it", "Certificado: renovación pendiente; Conectar volverá a intentarla."),
    ("Certificate: replaced by the server; ask for a new invitation", "Certificado: lo sustituyó el servidor; pida una invitación nueva"),
    ("Certificates", "Certificados"),
    ("Checking the server", "Comprobando el servidor"),
    ("Checking…", "Comprobando…"),
    ("Choose Connect in the Frivane menu to start the tunnel.", "Elija Conectar en el menú de Frivane para iniciar el túnel."),
    ("Choose File…", "Elegir archivo…"),
    ("Choose Folder…", "Elegir carpeta…"),
    ("Choose Join with Invitation once more with the same file. If this message comes back, keep the invitation file,", "Elija otra vez Unirse con una invitación con el mismo archivo. Si este mensaje vuelve, conserve el archivo de invitación,"),
    ("Choose key file…", "Elegir archivo de clave…"),
    ("Choose the Frivane folder you received from the person who invited you. It contains two folders, bundle and identity; do not change anything inside it.\n\nmacOS then asks for an administrator's name and password: Frivane needs them to install your identity.", "Elija la carpeta de Frivane que le envió quien le invitó. Contiene dos carpetas, bundle e identity; no cambie nada dentro.\n\nDespués macOS pide el nombre y la contraseña de un administrador: Frivane los necesita para instalar su identidad."),
    ("Choose the Frivane folder you received. It contains the folders bundle and identity.", "Elija la carpeta de Frivane que recibió. Contiene las carpetas bundle e identity."),
    ("Choose the folder itself, not an alias to it.", "Elija la carpeta misma, no un alias."),
    ("Choose the invitation file itself, not an alias or a folder.", "Elija el archivo de invitación mismo, no un alias ni una carpeta."),
    ("Choose the invitation file you received from the person who invited you (its name ends in .aegis-invite).\n\nFrivane then creates this Mac's key, contacts its server and asks for an administrator password to install your identity. It takes under a minute.", "Elija el archivo de invitación que le envió quien le invitó (su nombre termina en .aegis-invite).\n\nDespués Frivane crea la clave de este Mac, contacta con su servidor y pide una contraseña de administrador para instalar su identidad. Tarda menos de un minuto."),
    ("Choose the invitation file you received. Its name ends in .aegis-invite.", "Elija el archivo de invitación que recibió. Su nombre termina en .aegis-invite."),
    ("Choose the invitation file you received: its name ends in .aegis-invite.", "Elija el archivo de invitación que recibió: su nombre termina en .aegis-invite."),
    ("Choose the private key file. It stays in memory only.", "Elija el archivo de la clave privada. Permanece solo en la memoria."),
    ("Close", "Cerrar"),
    ("Configuring protection", "Configurando la protección"),
    ("Confirm the bridge and the devices' address range, then type an administrator password.", "Confirme el puente y el intervalo de direcciones de los dispositivos y, después, escriba una contraseña de administrador."),
    ("Connect", "Conectar"),
    ("Connect your own server", "Conecte su propio servidor"),
    ("Connected", "Conectado"),
    ("Connecting", "Conectando"),
    ("Connecting this device", "Conectando este dispositivo"),
    ("Connecting…", "Conectando…"),
    ("Connection cancelled: the server key was not confirmed.", "Conexión cancelada: no se confirmó la clave del servidor."),
    ("Connection refused: traffic is blocked", "Conexión rechazada: el tráfico está bloqueado"),
    ("Continue", "Continuar"),
    ("Continue Setup…", "Continuar la configuración…"),
    ("Copy Diagnostics", "Copiar diagnóstico"),
    ("Copy the diagnostics and send them to the person who invited you.", "Copie el diagnóstico y envíelo a quien le invitó."),
    ("Copy the identifier from the device list, not its name.", "Copie el identificador de la lista de dispositivos, no su nombre."),
    ("Could not connect to the server.", "No se pudo conectar con el servidor."),
    ("Delete File", "Eliminar archivo"),
    ("Device name", "Nombre del dispositivo"),
    ("Devices and certificates", "Dispositivos y certificados"),
    ("Devices and certificates…", "Dispositivos y certificados…"),
    ("Devices have no Internet while Frivane is disconnected. IPv6 and ping are not carried. Keep this Mac awake.", "Los dispositivos no tienen internet mientras Frivane está desconectado. IPv6 y ping no se transmiten. No deje que este Mac entre en reposo."),
    ("Devices on the shared network lose the Internet through Frivane, and this Mac's forwarding returns to what it was. An administrator password is needed.", "Los dispositivos de la red compartida dejan de tener internet a través de Frivane, y el reenvío de este Mac vuelve a como estaba. Hace falta una contraseña de administrador."),
    ("Devices on this Mac's shared network will reach the Internet only through Frivane.", "Los dispositivos de la red compartida de este Mac saldrán a internet solo a través de Frivane."),
    ("Diagnostics copied", "Diagnóstico copiado"),
    ("Diagnostics not copied", "Diagnóstico no copiado"),
    ("Diagnostics not saved", "Diagnóstico no guardado"),
    ("Diagnostics saved", "Diagnóstico guardado"),
    ("Disconnect", "Desconectar"),
    ("Disconnect and Quit", "Desconectar y salir"),
    ("Disconnect first", "Desconéctese primero"),
    ("Disconnect first, then import.", "Desconéctese primero y después importe."),
    ("Disconnect first, then join.", "Desconéctese primero y después únase."),
    ("Disconnect first, then try again.", "Desconéctese primero y después inténtelo de nuevo."),
    ("Disconnected", "Desconectado"),
    ("Disconnecting…", "Desconectando…"),
    ("Enter SSH access again; the saved host key is required.", "Vuelva a introducir el acceso SSH; se requiere la clave de servidor guardada."),
    ("Enter a device name. It cannot be empty or contain line breaks or invisible characters.", "Escriba un nombre de dispositivo. No puede estar vacío ni contener saltos de línea o caracteres invisibles."),
    ("Enter the SSH access again and press Remove server now. Nothing is removed before that.", "Vuelva a introducir el acceso SSH y pulse Eliminar el servidor ahora. Antes de eso no se elimina nada."),
    ("Enter the server address.", "Escriba la dirección del servidor."),
    ("Exact device ID", "ID exacto del dispositivo"),
    ("Finish Setup After Approval…", "Finalizar la configuración tras la aprobación…"),
    ("Finish Update…", "Finalizar la actualización…"),
    ("Finish updating Frivane", "Termine de actualizar Frivane"),
    ("First turn on Internet Sharing yourself in System Settings > General > Sharing; Frivane cannot turn it on.", "Active primero usted Compartir internet en Ajustes del Sistema > General > Compartir; Frivane no puede activarlo."),
    ("Force Stop Tunnel…", "Forzar la detención del túnel…"),
    ("Force stop the tunnel?", "¿Forzar la detención del túnel?"),
    ("Frivane asks macOS to stop every Frivane VPN connection. The Mac then uses its normal network, without the tunnel. The leak guard stays on.", "Frivane pide a macOS que detenga todas las conexiones VPN de Frivane. El Mac pasa entonces a su red normal, sin el túnel. La protección ante fugas sigue activada."),
    ("Frivane cannot use the invitation file where it is. Move it to your Downloads folder and try again.", "Frivane no puede usar el archivo de invitación donde está. Muévalo a su carpeta Descargas e inténtelo de nuevo."),
    ("Frivane changes its identity only while the tunnel is off. Choose Disconnect, then try again.", "Frivane cambia su identidad solo con el túnel desconectado. Elija Desconectar e inténtelo de nuevo."),
    ("Frivane could not ask for the administrator password because the macOS authorization service failed,", "Frivane no pudo pedir la contraseña de administrador: el servicio de autorización de macOS falló,"),
    ("Frivane could not ask for the administrator password because this Mac's system authorization rule for Frivane is not in the expected state,", "Frivane no pudo pedir la contraseña de administrador: la regla de autorización del sistema para Frivane en este Mac no está en el estado esperado,"),
    ("Frivane could not ask macOS to stop the tunnel. Open System Settings > VPN and switch Frivane off.", "Frivane no pudo pedir a macOS que detenga el túnel. Abra Ajustes del Sistema > VPN y desactive Frivane."),
    ("Frivane could not confirm the disconnect", "Frivane no pudo confirmar la desconexión"),
    ("Frivane could not confirm the import. Your folder was kept. Try the import again.", "Frivane no pudo confirmar la importación. Se conservó su carpeta. Vuelva a intentar la importación."),
    ("Frivane could not confirm the result. Try again with the same invitation file.", "Frivane no pudo confirmar el resultado. Inténtelo de nuevo con el mismo archivo de invitación."),
    ("Frivane could not confirm what was imported. Your folder was kept. Try again.", "Frivane no pudo confirmar qué se importó. Se conservó su carpeta. Inténtelo de nuevo."),
    ("Frivane could not connect", "Frivane no pudo conectar"),
    ("Frivane could not delete the invitation file because it changed or moved. Move it to the Trash yourself.", "Frivane no pudo eliminar el archivo de invitación porque cambió o se movió. Muévalo usted a la Papelera."),
    ("Frivane could not disconnect", "Frivane no pudo desconectar"),
    ("Frivane could not prepare this Mac for joining.", "Frivane no pudo preparar este Mac para unirse."),
    ("Frivane could not reach its server. Check the internet connection, then try again with the same invitation file.", "Frivane no pudo llegar a su servidor. Compruebe la conexión a internet e inténtelo de nuevo con el mismo archivo de invitación."),
    ("Frivane could not read its VPN configuration.", "Frivane no pudo leer su configuración VPN."),
    ("Frivane could not read the invitation file. Choose it again.", "Frivane no pudo leer el archivo de invitación. Vuelva a elegirlo."),
    ("Frivane could not read this folder as an invitation. Choose the Frivane folder you received and try again.", "Frivane no pudo leer esta carpeta como invitación. Elija la carpeta de Frivane que recibió e inténtelo de nuevo."),
    ("Frivane could not stop the tunnel", "Frivane no pudo detener el túnel"),
    ("Frivane could not write the file on the Desktop and left nothing there.", "Frivane no pudo escribir el archivo en el Escritorio y no dejó nada allí."),
    ("Frivane is already installed.", "Frivane ya está instalado."),
    ("Frivane is already joining with this invitation. Wait a minute, then try again.", "Frivane ya se está uniendo con esta invitación. Espere un minuto e inténtelo de nuevo."),
    ("Frivane is set up", "Frivane está configurado"),
    ("Frivane is still working", "Frivane sigue trabajando"),
    ("Frivane lives in the menu bar: look for the Frivane icon at the top of the screen.\n\nSetting it up takes four steps: turning on the Frivane network extension, turning on the leak guard, joining with the invitation file you received and adding the VPN configuration. macOS asks you to approve some of them.", "Frivane está en la barra de menús: busque el icono de Frivane en la parte superior de la pantalla.\n\nLa configuración tiene cuatro pasos: activar la extensión de red de Frivane, activar la protección ante fugas, unirse con el archivo de invitación que recibió y añadir la configuración VPN. macOS le pedirá que apruebe algunos."),
    ("Frivane refused this network or Mac. Nothing was changed. Copy the diagnostics and send them to the person who invited you.", "Frivane rechazó esta red o este Mac. No se cambió nada. Copie el diagnóstico y envíelo a quien le invitó."),
    ("Frivane replaces its network extension with the new version. This takes a few seconds and usually needs no approval.", "Frivane sustituye su extensión de red por la versión nueva. Tarda unos segundos y normalmente no pide aprobación."),
    ("Frivane sends your traffic through its network extension. macOS will ask you to allow it in System Settings; Frivane shows you where.", "Frivane envía el tráfico por su extensión de red. macOS le pedirá que la permita en Ajustes del Sistema; Frivane le muestra dónde."),
    ("Frivane stopped reconnecting, and the internet stays blocked. Choose Disconnect to use the internet without Frivane, then try Connect again.", "Frivane dejó de reconectar e internet sigue bloqueado. Elija Desconectar para usar internet sin Frivane y, después, pruebe Conectar de nuevo."),
    ("Frivane works only from the Applications folder. Quit Frivane, drag Frivane into Applications in Finder, and open it from there.", "Frivane solo funciona desde la carpeta Aplicaciones. Salga de Frivane, arrastre Frivane a Aplicaciones en Finder y ábralo desde allí."),
    ("Frivane writes one file on the Desktop. Its name starts with Frivane-диагностика- and ends with .txt. The file contains the app version and build, the macOS version, the architecture, the state of the extension and the leak guard, the certificate state and dates, and the last tunnel and carrier error codes. It does not contain IP addresses, Wi-Fi names, keys or the full device identifier. Send the file to the person who invited you.", "Frivane escribe un archivo en el Escritorio. Su nombre empieza por Frivane-диагностика- y termina en .txt. El archivo contiene la versión y la compilación de la aplicación, la versión de macOS, la arquitectura, el estado de la extensión y de la protección ante fugas, el estado y las fechas del certificado, y los últimos códigos de error del túnel y de los transportes. No contiene direcciones IP, nombres de redes Wi-Fi, claves ni el identificador completo del dispositivo. Envíe el archivo a quien le invitó."),
    ("Import", "Importar"),
    ("Import Invitation Folder…", "Importar carpeta de invitación…"),
    ("Import an invitation folder", "Importar una carpeta de invitación"),
    ("Import and Keep Folder", "Importar y conservar la carpeta"),
    ("Import and Remove Folder", "Importar y eliminar la carpeta"),
    ("Importing your invitation…", "Importando su invitación…"),
    ("Install server", "Instalar servidor"),
    ("Installing", "Instalando"),
    ("Internal installer error.", "Error interno del instalador."),
    ("Invitation imported", "Invitación importada"),
    ("Invitation saved", "Invitación guardada"),
    ("Invite a device", "Invitar un dispositivo"),
    ("It finishes in the background on its own; the tunnel and the leak guard stay as they are.", "Termina por sí solo en segundo plano; el túnel y la protección ante fugas se quedan como están."),
    ("Join", "Unirse"),
    ("Join with Another Invitation…", "Unirse con otra invitación…"),
    ("Join with Invitation…", "Unirse con una invitación…"),
    ("Join with your invitation", "Unirse con su invitación"),
    ("Joining did not finish", "No se terminó de unir"),
    ("Joining did not start", "No se empezó a unir"),
    ("Joining failed.", "No se pudo unir."),
    ("Joining: checking the invitation…", "Unirse: comprobando la invitación…"),
    ("Joining: contacting the Frivane server…", "Unirse: contactando con el servidor de Frivane…"),
    ("Joining: creating this Mac's key…", "Unirse: creando la clave de este Mac…"),
    ("Joining: installing your identity…", "Unirse: instalando su identidad…"),
    ("Joining: waiting for the administrator password…", "Unirse: esperando la contraseña de administrador…"),
    ("Keep File", "Conservar archivo"),
    ("Keep the invitation file.", "Conserve el archivo de invitación."),
    ("Key", "Clave"),
    ("Key passphrase, if any", "Frase de contraseña de la clave, si la tiene"),
    ("Last action:", "Última acción:"),
    ("Later", "Más tarde"),
    ("Leak guard: could not be read", "Protección ante fugas: no se pudo leer el estado"),
    ("Leak guard: not checked yet", "Protección ante fugas: aún no comprobada"),
    ("Leak guard: off (Frivane turns it on before it connects)", "Protección ante fugas: desactivada (Frivane la activa antes de conectar)"),
    ("Leak guard: on", "Protección ante fugas: activada"),
    ("Leak guard: on, but not running", "Protección ante fugas: activada, pero no está en ejecución"),
    ("Leak guard: on, guarding traffic", "Protección ante fugas: activada, vigila el tráfico"),
    ("Limits by device address (MAC) are not enforced on this bridge.", "Los límites por dirección del dispositivo (MAC) no se aplican en este puente."),
    ("List devices", "Listar dispositivos"),
    ("List devices first to find the exact ID. Revocation is permanent, including your own device.", "Pulse primero «Listar dispositivos» para hallar el ID exacto. La revocación es permanente, también para su propio dispositivo."),
    ("Local network", "Red local"),
    ("Login", "Usuario"),
    ("Manage devices…", "Gestionar dispositivos…"),
    ("More", "Más"),
    ("More than one Frivane VPN configuration exists. Remove the extra ones in System Settings > VPN, then try again.", "Hay más de una configuración VPN de Frivane. Quite las que sobran en Ajustes del Sistema > VPN e inténtelo de nuevo."),
    ("Move Frivane to Applications", "Mueva Frivane a Aplicaciones"),
    ("Move Frivane to the Applications folder", "Mueva Frivane a la carpeta Aplicaciones"),
    ("Name device…", "Nombrar dispositivo…"),
    ("Name the device receiving this invitation (1–128 UTF-8 bytes).", "Ponga nombre al dispositivo que recibe esta invitación (1–128 bytes UTF-8)."),
    ("Needs approval in System Settings", "Hace falta una aprobación en Ajustes del Sistema"),
    ("Network extension not responding", "La extensión de red no responde"),
    ("Network sharing did not finish; check the status and try again.", "El uso compartido de la red no terminó; compruebe el estado e inténtelo de nuevo."),
    ("Network sharing is locked; turn it off, then on again.", "El uso compartido de la red está bloqueado; apáguelo y vuelva a encenderlo."),
    ("Network sharing is off.", "El uso compartido de la red está desactivado."),
    ("Network sharing is on. Devices get the Internet while Frivane is connected.", "El uso compartido de la red está activo. Los dispositivos tienen internet mientras Frivane está conectado."),
    ("Network sharing was not turned off", "No se desactivó el uso compartido de la red"),
    ("Network sharing was not turned on", "No se activó el uso compartido de la red"),
    ("Network sharing: allow Frivane in Login Items", "Uso compartido de la red: permita Frivane en Ítems de inicio"),
    ("Network sharing: locked; turn it off or on again", "Uso compartido de la red: bloqueado; apáguelo o vuelva a encenderlo"),
    ("Network sharing: on for", "Uso compartido de la red: activo para"),
    ("Network sharing: turning off…", "Uso compartido de la red: se está apagando…"),
    ("Network sharing: waiting for the tunnel (devices are blocked)", "Uso compartido de la red: espera al túnel (los dispositivos están bloqueados)"),
    ("No administrator approved it; nothing was changed.", "Ningún administrador lo aprobó; no se cambió nada."),
    ("No administrator approved the import. Nothing was changed.", "Ningún administrador aprobó la importación. No se cambió nada."),
    ("No administrator password was entered, so nothing was installed. Choose Join with Invitation again with the same file to finish.", "No se escribió la contraseña de administrador, así que no se instaló nada. Vuelva a elegir Unirse con una invitación con el mismo archivo para terminar."),
    ("No shared network was found. Turn on Internet Sharing in System Settings > General > Sharing (or start the virtual machine that shares this Mac's network), then try again.", "No se encontró una red compartida. Active Compartir internet en Ajustes del Sistema > General > Compartir (o inicie la máquina virtual que comparte la red de este Mac) e inténtelo de nuevo."),
    ("Not Now", "Ahora no"),
    ("Open System Settings", "Abrir Ajustes del Sistema"),
    ("Open System Settings…", "Abrir Ajustes del Sistema…"),
    ("Own Server…", "Servidor propio…"),
    ("Own server", "Servidor propio"),
    ("Owner action failed. Check the saved SSH key and update the signed server package if needed.", "La acción del propietario falló. Compruebe la clave SSH guardada y, si hace falta, actualice el paquete firmado del servidor."),
    ("Owner status", "Estado del propietario"),
    ("Password", "Contraseña"),
    ("Paste the private key (-----BEGIN … KEY-----) or choose a file below", "Pegue la clave privada (-----BEGIN … KEY-----) o elija un archivo abajo"),
    ("Paste them into a message to the person who invited you. They hold states and error codes only: no keys, invitation, user name or full IP address.", "Péguelo en un mensaje para quien le invitó. Contiene solo estados y códigos de error: ni claves, ni invitación, ni nombre de usuario, ni una dirección IP completa."),
    ("Permanent revocation", "Revocación permanente"),
    ("Protection was switched off: traffic is blocked", "Se desactivó la protección: el tráfico está bloqueado"),
    ("Quit", "Salir"),
    ("Quit Anyway", "Salir de todos modos"),
    ("Quit Frivane", "Salir de Frivane"),
    ("Quit Frivane?", "¿Salir de Frivane?"),
    ("Quit and Stay Connected", "Salir y seguir conectado"),
    ("Reconnect", "Reconectar"),
    ("Reconnect to apply?", "¿Reconectar para aplicar?"),
    ("Remove server", "Eliminar servidor"),
    ("Remove server now", "Eliminar el servidor ahora"),
    ("Remove the folder after importing?", "¿Eliminar la carpeta después de importar?"),
    ("Replace", "Reemplazar"),
    ("Replace this Mac's Frivane identity?", "¿Reemplazar la identidad de Frivane de este Mac?"),
    ("Restart needed", "Hace falta reiniciar"),
    ("Revoke device…", "Revocar dispositivo…"),
    ("SSH key", "Clave SSH"),
    ("SSH password", "Contraseña SSH"),
    ("SSH port", "Puerto SSH"),
    ("Save", "Guardar"),
    ("Save Diagnostics…", "Guardar diagnóstico…"),
    ("Save diagnostics to the Desktop?", "¿Guardar el diagnóstico en el Escritorio?"),
    ("Send this file only to the device you invite. It works once. On a Mac, open Frivane and choose Join with Invitation…", "Envíe este archivo solo al dispositivo que usted invita. Se puede usar una vez. En un Mac, abra Frivane y elija Unirse con una invitación…"),
    ("Server", "Servidor"),
    ("Server address", "Dirección del servidor"),
    ("Server address and SSH access. The password and key are used once and not saved.", "Dirección del servidor y acceso SSH. La contraseña y la clave se usan una sola vez y no se guardan."),
    ("Server removed: firewall warnings", "Servidor eliminado: avisos del cortafuegos"),
    ("Set Up Frivane…", "Configurar Frivane…"),
    ("Set Up Now", "Configurar ahora"),
    ("Setup needed: add the VPN configuration", "Hace falta configurar: añada la configuración VPN"),
    ("Setup needed: join with your invitation", "Hace falta configurar: únase con su invitación"),
    ("Setup needed: turn on the leak guard", "Hace falta configurar: active la protección ante fugas"),
    ("Setup needed: turn on the network extension", "Hace falta configurar: active la extensión de red"),
    ("Share", "Compartir"),
    ("Share Frivane with This Mac's Network…", "Compartir Frivane con la red de este Mac…"),
    ("Share Frivane with this Mac's network", "Compartir Frivane con la red de este Mac"),
    ("Sign in with", "Iniciar sesión con"),
    ("Stay Open", "Seguir abierto"),
    ("Stop Sharing", "Dejar de compartir"),
    ("Stop Sharing with the Network…", "Dejar de compartir con la red…"),
    ("Stop Tunnel", "Detener el túnel"),
    ("Stop requested.", "Se pidió detener."),
    ("Stop sharing with the network?", "¿Dejar de compartir con la red?"),
    ("Stopping the tunnel…", "Deteniendo el túnel…"),
    ("TCP only", "Solo TCP"),
    ("That bridge or address range is not accepted; nothing was changed.", "Ese puente o intervalo de direcciones no se acepta; no se cambió nada."),
    ("That name on the Desktop is a link. Frivane did not follow it and wrote nothing.", "Ese nombre en el Escritorio es un enlace. Frivane no lo siguió y no escribió nada."),
    ("The Frivane network extension did not answer in time. Try again.", "La extensión de red de Frivane no respondió a tiempo. Inténtelo de nuevo."),
    ("The Frivane network extension is not on", "La extensión de red de Frivane no está activada"),
    ("The Frivane network extension is not running. Choose Finish Setup first.", "La extensión de red de Frivane no está en ejecución. Elija primero Finalizar la configuración."),
    ("The Frivane network extension is not running. Choose Set Up Frivane first.", "La extensión de red de Frivane no está en ejecución. Elija primero Configurar Frivane."),
    ("The Frivane network extension is on.", "La extensión de red de Frivane está activada."),
    ("The Frivane network extension refused the new identity.", "La extensión de red de Frivane rechazó la identidad nueva."),
    ("The Frivane network extension refused the request. If you have not joined with your invitation yet, do that first; otherwise copy the diagnostics and send them to the person who invited you.", "La extensión de red de Frivane rechazó la solicitud. Si aún no se unió con su invitación, hágalo primero; si no, copie el diagnóstico y envíelo a quien le invitó."),
    ("The Frivane network extension refused this invitation. Ask the person who invited you for a new one.", "La extensión de red de Frivane rechazó esta invitación. Pida otra a quien le invitó."),
    ("The Frivane network helper is not available; reinstall Frivane or try again.", "El asistente de red de Frivane no está disponible; vuelva a instalar Frivane o inténtelo de nuevo."),
    ("The Frivane server cannot accept this Mac until the person who invited you fixes it there.", "El servidor de Frivane no puede aceptar este Mac hasta que quien le invitó lo corrija allí."),
    ("The VPN configuration changed. Refresh and try again.", "La configuración VPN cambió. Actualice el estado e inténtelo de nuevo."),
    ("The VPN configuration could not be used.", "No se pudo usar la configuración VPN."),
    ("The VPN configuration is ready.", "La configuración VPN está lista."),
    ("The VPN configuration was not added", "No se añadió la configuración VPN"),
    ("The VPN configuration was not added. Try again and allow it when macOS asks (your password or Touch ID).", "No se añadió la configuración VPN. Inténtelo de nuevo y permítalo cuando macOS lo pida (su contraseña o Touch ID)."),
    ("The administrator password was accepted, but macOS did not confirm the approval to the Frivane network extension,", "Se aceptó la contraseña de administrador, pero macOS no confirmó la aprobación a la extensión de red de Frivane,"),
    ("The certificate can no longer connect: ask for a new invitation, then choose Join with Invitation", "Con este certificado ya no se puede conectar: pida una invitación nueva y elija Unirse con una invitación"),
    ("The certificate issued for this invitation has already expired. Ask the person who invited you for a new invitation.", "El certificado emitido para esta invitación ya caducó. Pida una invitación nueva a quien le invitó."),
    ("The file was kept", "Se conservó el archivo"),
    ("The file {name} is on the Desktop. Send it to the person who invited you.", "El archivo {name} está en el Escritorio. Envíelo a quien le invitó."),
    ("The folder holds your private key. After a successful import Frivane can remove it from this Mac, after checking that nothing in it changed. Keep it if you may need to set up Frivane again on this Mac.", "La carpeta contiene su clave privada. Después de una importación correcta, Frivane puede quitarla de este Mac, tras comprobar que nada en ella cambió. Consérvela si puede necesitar configurar Frivane otra vez en este Mac."),
    ("The import failed.", "La importación falló."),
    ("The installer on the server stopped.", "El instalador del servidor se detuvo."),
    ("The internet is blocked so that nothing leaves unprotected. Choose Turn On Leak Guard to reconnect, or Disconnect to use the internet without Frivane.", "Internet está bloqueado para que nada salga sin protección. Elija Activar la protección ante fugas para reconectar, o Desconectar para usar internet sin Frivane."),
    ("The invitation could not be saved. Choose Invite a device again.", "No se pudo guardar la invitación. Vuelva a elegir Invitar un dispositivo."),
    ("The invitation file cannot be used again. Delete it from this Mac?", "El archivo de invitación no se puede volver a usar. ¿Eliminarlo de este Mac?"),
    ("The invitation for this Mac is kept. To try again, choose Join with Invitation… and this file:", "Se conserva la invitación de este Mac. Para intentarlo de nuevo, elija Unirse con una invitación… y este archivo:"),
    ("The invitation is in Downloads.", "La invitación está en Descargas."),
    ("The invitation is saved. Certificate renewal did not start. Choose Update and check the timer.", "La invitación está guardada. No se inició la renovación del certificado. Elija Actualizar y compruebe el temporizador."),
    ("The invitation is saved. One completion step still needs attention. Retry the registry update and check the timer.", "La invitación está guardada. Un paso final todavía requiere atención. Repita la actualización del registro y compruebe el temporizador."),
    ("The invitation is saved. The registry refresh timer did not start, so the device policy expires in one hour. Retry the registry update and check the timer.", "La invitación está guardada. El temporizador de actualización del registro no se inició, así que la política del dispositivo caduca en una hora. Repita la actualización del registro y compruebe el temporizador."),
    ("The invitation was not imported", "No se importó la invitación"),
    ("The leak guard is not on", "La protección ante fugas no está activada"),
    ("The leak guard is not running, so Frivane does not connect. Choose Turn On Leak Guard, or restart the Mac and try again.", "La protección ante fugas no está en ejecución, así que Frivane no se conecta. Elija Activar la protección ante fugas, o reinicie el Mac e inténtelo de nuevo."),
    ("The leak guard is on.", "La protección ante fugas está activada."),
    ("The leak guard needs your permission. Choose Turn On Leak Guard again and click Allow when macOS asks whether Frivane may filter network content.", "La protección ante fugas necesita su permiso. Vuelva a elegir Activar la protección ante fugas y pulse Permitir cuando macOS pregunte si Frivane puede filtrar contenido de red."),
    ("The private key could not be read.", "No se pudo leer la clave privada."),
    ("The provision library is not next to the app.", "La biblioteca de instalación no está junto a la aplicación."),
    ("The request to turn on the Frivane network extension was cancelled.", "Se canceló la solicitud de activar la extensión de red de Frivane."),
    ("The saved Frivane VPN configuration does not match your current server. Choose Connect again. If this message comes back, remove the Frivane VPN configuration in System Settings > VPN, then choose Connect.", "La configuración VPN guardada de Frivane no corresponde a su servidor actual. Elija Conectar otra vez. Si este mensaje vuelve, quite la configuración VPN de Frivane en Ajustes del Sistema > VPN y elija Conectar."),
    ("The server is installed", "El servidor está instalado"),
    ("The server is installed, but its invitation does not fit this app.", "El servidor está instalado, pero su invitación no sirve para esta aplicación."),
    ("The server is installed, but the invitation could not be returned. Choose Invite a device; do not reinstall.", "El servidor está instalado, pero no se pudo obtener la invitación. Elija Invitar un dispositivo; no vuelva a instalar."),
    ("The server is installed.", "El servidor está instalado."),
    ("The server is installed. Choose Invite a device to join this Mac.", "El servidor está instalado. Elija Invitar un dispositivo para unir este Mac."),
    ("The server is installed. This Mac is joining it.", "El servidor está instalado. Este Mac se está uniendo a él."),
    ("The server package is not in the app.", "El paquete del servidor no está en la aplicación."),
    ("The server was removed.", "Se eliminó el servidor."),
    ("The tunnel and the leak guard keep protecting this Mac after the menu closes. To disconnect later, open Frivane again from the Applications folder.", "El túnel y la protección ante fugas siguen protegiendo este Mac después de cerrar el menú. Para desconectar más tarde, vuelva a abrir Frivane desde la carpeta Aplicaciones."),
    ("The tunnel is already connecting or connected.", "El túnel ya se está conectando o está conectado."),
    ("The tunnel is not connected", "El túnel no está conectado"),
    ("This Mac already has a working Frivane identity. Join with another invitation only if the person who invited you asked you to.", "Este Mac ya tiene una identidad de Frivane que funciona. Únase con otra invitación solo si quien le invitó se lo pidió."),
    ("This Mac already has an Frivane identity that may still work. Joining with this invitation replaces it. Continue only if the person who invited you asked you to.", "Este Mac ya tiene una identidad de Frivane que puede seguir funcionando. Unirse con esta invitación la reemplaza. Continúe solo si quien le invitó se lo pidió."),
    ("This Mac's date and time look wrong. Turn on Set time and date automatically in System Settings > General > Date & Time, then try again.", "La fecha y la hora de este Mac parecen incorrectas. Active Ajustar fecha y hora automáticamente en Ajustes del Sistema > General > Fecha y hora, e inténtelo de nuevo."),
    ("This file cannot be used", "Este archivo no se puede usar"),
    ("This file is not a valid Frivane invitation, or it was changed. Ask the person who invited you to send it again.", "Este archivo no es una invitación de Frivane válida, o fue modificado. Pida a quien le invitó que lo envíe de nuevo."),
    ("This folder holds an item Frivane does not expect. It must hold only the bundle and identity folders it came with. Finder may have added a hidden .DS_Store file: in Finder press Shift-Command-Period to show hidden files, move .DS_Store to the Trash, and try again.", "Esta carpeta contiene un elemento que Frivane no espera. Solo debe contener las carpetas bundle e identity con las que vino. Finder pudo añadir un archivo oculto .DS_Store: en Finder pulse Shift-Command-punto para mostrar los archivos ocultos, mueva .DS_Store a la Papelera e inténtelo de nuevo."),
    ("This folder is incomplete. Choose the Frivane folder you received: it holds exactly two folders, bundle and identity, with your enrolled identity.", "Esta carpeta está incompleta. Elija la carpeta de Frivane que recibió: contiene exactamente dos carpetas, bundle e identity, con su identidad inscrita."),
    ("This folder must be private to you. In Finder select it, choose File > Get Info, and under Sharing & Permissions set every entry other than you to No Access (also for the bundle and identity folders inside), then try again.", "Esta carpeta debe ser privada para usted. Selecciónela en Finder, elija Archivo > Obtener información y, en Compartir y permisos, ponga Sin acceso en todas las entradas salvo la suya (también en las carpetas bundle e identity de dentro) e inténtelo de nuevo."),
    ("This invitation has expired or was already used. Ask the person who invited you for a new one.", "Esta invitación caducó o ya se usó. Pida otra a quien le invitó."),
    ("This is my server", "Este es mi servidor"),
    ("Try once more. If this message comes back,", "Inténtelo una vez más. Si este mensaje vuelve,"),
    ("Try the import once more. If this message comes back,", "Intente importar una vez más. Si este mensaje vuelve,"),
    ("Trying again will not help.", "Volver a intentarlo no servirá."),
    ("Turn On Leak Guard…", "Activar la protección ante fugas…"),
    ("Turn on the Frivane network extension", "Active la extensión de red de Frivane"),
    ("Turn on the leak guard", "Active la protección ante fugas"),
    ("Turning on the leak guard…", "Activando la protección ante fugas…"),
    ("Turning on the network extension…", "Activando la extensión de red…"),
    ("Type this ID again to permanently revoke it. Old invitations will not restore access.", "Escriba este ID otra vez para revocarlo de forma permanente. Las invitaciones antiguas no devolverán el acceso."),
    ("Until the tunnel connects, macOS holds your traffic so that nothing leaves outside it, and that continues after you quit. Disconnect to give the Mac its normal network back.", "Hasta que el túnel se conecte, macOS retiene el tráfico para que nada salga fuera de él, y eso continúa después de salir. Desconéctese para devolver al Mac su red normal."),
    ("Update", "Actualizar"),
    ("Update ready: disconnect, then choose Finish Update", "Actualización lista: desconéctese y elija Finalizar la actualización"),
    ("Update ready: finish installing it", "Actualización lista: termine de instalarla"),
    ("Update server", "Actualizar servidor"),
    ("Update the program and keep the authority, or use it as it is and only issue an invitation.", "Actualice el programa y conserve la autoridad de certificación, o úselo tal cual y solo emita una invitación."),
    ("Use a port from 1 to 65535. The SSH, protection, and device ports must differ.", "Utilice un puerto del 1 al 65535. Los puertos de SSH, de la protección y de los dispositivos deben ser distintos."),
    ("Use as is", "Usar tal cual"),
    ("Welcome to Frivane", "Bienvenido a Frivane"),
    ("While sharing is on, this Mac forwards nothing else: other virtual machines' shared networking stops.", "Mientras el uso compartido está activo, este Mac no reenvía nada más: la red compartida de otras máquinas virtuales deja de funcionar."),
    ("While the tunnel runs, the leak guard stops apps from sending traffic outside it. macOS will ask whether Frivane may filter network content: click Allow.", "Mientras el túnel funciona, la protección ante fugas impide que las aplicaciones envíen tráfico fuera de él. macOS preguntará si Frivane puede filtrar contenido de red: pulse Permitir."),
    ("You joined Frivane", "Se unió a Frivane"),
    ("You joined Frivane, but some temporary files could not be removed. Choose Connect to start the tunnel.", "Se unió a Frivane, pero no se pudieron eliminar algunos archivos temporales. Elija Conectar para iniciar el túnel."),
    ("You joined Frivane, but the previous identity could not be removed completely.", "Se unió a Frivane, pero no se pudo eliminar por completo la identidad anterior."),
    ("You joined Frivane. Choose Connect to start the tunnel.", "Se unió a Frivane. Elija Conectar para iniciar el túnel."),
    ("Your Frivane identity is ready. Choose Connect.", "Su identidad de Frivane está lista. Elija Conectar."),
    ("Your invitation names a different relay than the VPN configuration. Try again; Frivane updates the configuration.", "Su invitación indica un servidor distinto del de la configuración VPN. Inténtelo de nuevo; Frivane actualiza la configuración."),
    ("Your invitation was imported, but its folder could not be removed completely. Move it to the Trash yourself.", "Se importó su invitación, pero no se pudo eliminar la carpeta por completo. Muévala usted a la Papelera."),
    ("Your invitation was imported, but the previous identity could not be removed completely.", "Se importó su invitación, pero no se pudo eliminar por completo la identidad anterior."),
    ("Your invitation was imported.", "Se importó su invitación."),
    ("code:", "código:"),
    ("copy the diagnostics and send them to the person who invited you.", "copie el diagnóstico y envíelo a quien le invitó."),
    ("macOS completed the activation request, but the extension that answered is not this Frivane build. Restarting the Mac does not replace it.", "macOS completó la solicitud de activación, pero la extensión que respondió no es esta compilación de Frivane. Reiniciar el Mac no la sustituye."),
    ("macOS completed the activation request, but the new Frivane network extension is not ready. Restart the Mac, then choose Finish Setup again.", "macOS completó la solicitud de activación, pero la nueva extensión de red de Frivane aún no está lista. Reinicie el Mac y vuelva a elegir Finalizar la configuración."),
    ("macOS could not turn on the Frivane network extension.", "macOS no pudo activar la extensión de red de Frivane."),
    ("macOS could not turn on the leak guard.", "macOS no pudo activar la protección ante fugas."),
    ("macOS did not answer in time. Choose Finish Setup again.", "macOS no respondió a tiempo. Vuelva a elegir Finalizar la configuración."),
    ("macOS did not answer in time. Choose Turn On Leak Guard again and answer the macOS alert.", "macOS no respondió a tiempo. Vuelva a elegir Activar la protección ante fugas y responda al aviso de macOS."),
    ("macOS did not answer in time. If it asked to add a VPN configuration, allow it, then try again.", "macOS no respondió a tiempo. Si pidió añadir una configuración VPN, permítalo e inténtelo de nuevo."),
    ("macOS finishes turning on the Frivane network extension after a restart. Restart the Mac, then open Frivane again.", "macOS terminará de activar la extensión de red de Frivane después de reiniciar. Reinicie el Mac y vuelva a abrir Frivane."),
    ("macOS has not reported the tunnel as disconnected yet. Stay open to watch it, or quit anyway.", "macOS aún no ha informado de que el túnel está desconectado. Siga abierto para observarlo, o salga de todos modos."),
    ("macOS is waiting for you to allow Frivane in System Settings. Switch Frivane on there, then choose Finish Setup again.", "macOS espera a que permita Frivane en Ajustes del Sistema. Actívelo allí y vuelva a elegir Finalizar la configuración."),
    ("macOS needs your permission to turn on the Frivane network extension.\n\nIn System Settings, open General > Login Items & Extensions, find Network Extensions (click the ⓘ button next to it) and switch Frivane on. You may need your password.\n\nFrivane waits up to two minutes. If it stops waiting, choose Finish Setup again.", "macOS necesita su permiso para activar la extensión de red de Frivane.\n\nEn Ajustes del Sistema, abra General > Ítems de inicio y extensiones, busque Extensiones de red (pulse el botón ⓘ junto a ellas) y active Frivane. Puede que necesite su contraseña.\n\nFrivane espera hasta dos minutos. Si deja de esperar, vuelva a elegir Finalizar la configuración."),
    ("macOS needs your permission to turn on the Frivane network extension.\n\nIn System Settings, open Privacy & Security, scroll down to Security and click Allow next to the message about Frivane. You may need your password.\n\nFrivane waits up to two minutes. If it stops waiting, choose Finish Setup again.", "macOS necesita su permiso para activar la extensión de red de Frivane.\n\nEn Ajustes del Sistema, abra Privacidad y seguridad, baje hasta Seguridad y pulse Permitir junto al mensaje sobre Frivane. Puede que necesite su contraseña.\n\nFrivane espera hasta dos minutos. Si deja de esperar, vuelva a elegir Finalizar la configuración."),
    ("macOS refused the clipboard. Try again.", "macOS rechazó el portapapeles. Inténtelo de nuevo."),
    ("macOS refused the request.", "macOS rechazó la solicitud."),
    ("macOS refused to start the tunnel.", "macOS rechazó iniciar el túnel."),
    ("macOS will ask whether Frivane may add VPN configurations: click Allow (you may need your password or Touch ID). Answer within 30 seconds.", "macOS preguntará si Frivane puede añadir configuraciones VPN: pulse Permitir (puede que necesite su contraseña o Touch ID). Responda en 30 segundos."),
    ("rule:", "regla:"),
    ("so nothing was changed.", "así que no se cambió nada."),
    ("so nothing was installed.", "así que no se instaló nada."),
    ("unknown", "desconocido"),
    ("☐ TCP only (no QUIC)", "☐ Solo TCP (sin QUIC)"),
    ("☑ TCP only (no QUIC)", "☑ Solo TCP (sin QUIC)"),
];

pub fn spanish(en: &str) -> Option<&'static str> {
    EN_ES
        .binary_search_by(|row| row.0.cmp(en))
        .ok()
        .map(|index| EN_ES[index].1)
}

#[cfg(test)]
mod tests {
    use super::{spanish, EN_ES};

    const INDIRECT: &[&str] = &[
        "en,ru",
        "SEND_DIAGNOSTICS.0,SEND_DIAGNOSTICS.1",
        "copy.title_en,copy.title_ru",
        "copy.body_en,copy.body_ru",
    ];

    const STAGES: &[&str] = &[
        "Connecting",
        "Checking the server",
        "Installing",
        "Configuring protection",
        "Connecting this device",
    ];

    fn without_test_items(src: &str) -> String {
        let mut out = String::new();
        let mut i = 0;
        while i < src.len() {
            if src[i..].starts_with("#[cfg(test)]") {
                let mut j = i + "#[cfg(test)]".len();
                j = skip_ws(src, j);
                let mut k = j;
                while k < src.len() && !matches!(src.as_bytes()[k], b'{' | b';') {
                    k += 1;
                }
                if k < src.len() && src.as_bytes()[k] == b'{' {
                    i = skip_brace(src, k);
                    continue;
                }
            }
            out.push(src[i..].chars().next().unwrap());
            i += src[i..].chars().next().unwrap().len_utf8();
        }
        out
    }

    fn skip_ws(src: &str, mut i: usize) -> usize {
        while i < src.len() && matches!(src.as_bytes()[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    }

    fn skip_brace(src: &str, open: usize) -> usize {
        let mut depth = 0;
        let mut i = open;
        while i < src.len() {
            match src.as_bytes()[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        src.len()
    }

    fn decode_string(src: &str, start: usize) -> Option<(String, usize)> {
        if start >= src.len() || src.as_bytes()[start] != b'"' {
            return None;
        }
        let bytes = src.as_bytes();
        let mut i = start + 1;
        let mut out = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let next = *bytes.get(i + 1)?;
                    match next {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'\\' => out.push('\\'),
                        b'"' => out.push('"'),
                        b'\'' => out.push('\''),
                        b'0' => out.push('\0'),
                        b'u' if bytes.get(i + 2) == Some(&b'{') => {
                            let end = src[i + 3..].find('}')? + i + 3;
                            let code = u32::from_str_radix(&src[i + 3..end], 16).ok()?;
                            out.push(char::from_u32(code)?);
                            i = end + 1;
                            continue;
                        }
                        _ => return None,
                    }
                    i += 2;
                }
                b'"' => return Some((out, i + 1)),
                b'\n' => return None,
                _ => {
                    let ch = src[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        None
    }

    fn argument_text(src: &str, start: usize) -> (String, usize) {
        let bytes = src.as_bytes();
        let mut depth = 0;
        let mut i = start;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => break,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => break,
                _ => {}
            }
            i += src[i..].chars().next().unwrap().len_utf8();
        }
        (src[start..i].trim().to_owned(), i)
    }

    fn calls(src: &str, name: &str) -> Vec<(Option<(String, String)>, String)> {
        let mut found = Vec::new();
        let token = format!("{name}(");
        let mut from = 0;
        while let Some(at) = src[from..].find(&token) {
            let start = from + at;
            let previous = src[..start].chars().next_back();
            from = start + token.len();
            if previous.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                continue;
            }
            if src[..start].ends_with("fn ") {
                continue;
            }
            let mut i = skip_ws(src, start + token.len());
            if let Some((english, next)) = decode_string(src, i) {
                i = skip_ws(src, next);
                if src[i..].starts_with(',') {
                    i = skip_ws(src, i + 1);
                    if let Some((russian, _)) = decode_string(src, i) {
                        found.push((Some((english, russian)), String::new()));
                        continue;
                    }
                }
            }
            let (first, mut i) = argument_text(src, i);
            i = skip_ws(src, i);
            let second = if src[i..].starts_with(',') {
                argument_text(src, skip_ws(src, i + 1)).0
            } else {
                String::new()
            };
            let signature = format!("{first},{second}")
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            found.push((None, signature));
        }
        found
    }

    fn string_after(src: &str, marker: &str) -> Option<String> {
        let at = src.find(marker)?;
        let i = skip_ws(src, at + marker.len());
        decode_string(src, i).map(|(text, _)| text)
    }

    fn placeholders(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find(['{', '}']) {
            assert_ne!(
                rest[at..].chars().next(),
                Some('}'),
                "stray brace in {text:?}"
            );
            let after = &rest[at + '{'.len_utf8()..];
            let end = after
                .find('}')
                .unwrap_or_else(|| panic!("unclosed brace in {text:?}"));
            let name = &after[..end];
            assert!(placeholder_name(name), "bad placeholder in {text:?}");
            out.push(name.to_owned());
            rest = &after[end + '}'.len_utf8()..];
        }
        out
    }

    fn placeholder_name(name: &str) -> bool {
        let mut chars = name.chars();
        match chars.next() {
            Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
            _ => return false,
        }
        chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    }

    fn cyrillic(text: &str) -> bool {
        text.chars()
            .any(|ch| ('\u{0400}'..='\u{04FF}').contains(&ch))
    }

    fn sources() -> Vec<(&'static str, &'static str)> {
        vec![
            ("explain.rs", include_str!("menu_model/explain.rs")),
            ("certificate.rs", include_str!("menu_model/certificate.rs")),
            ("menu_model.rs", include_str!("menu_model.rs")),
            ("menu_l10n.rs", include_str!("menu_l10n.rs")),
            ("menu_flow.rs", include_str!("menu_flow.rs")),
            ("gateway_menu.rs", include_str!("gateway_menu.rs")),
            (
                "own_server_window.rs",
                include_str!("bin/host/own_server_window.rs"),
            ),
            (
                "own_server_lifecycle.rs",
                include_str!("bin/host/own_server_lifecycle.rs"),
            ),
            ("menu_app.rs", include_str!("bin/host/menu_app.rs")),
            (
                "install_completion.rs",
                include_str!("bin/host/install_completion.rs"),
            ),
        ]
    }

    fn alert_fields(src: &str) -> Vec<(&str, String)> {
        let markers = ["title_en:", "title_ru:", "body_en:", "body_ru:"];
        let mut found = Vec::new();
        let mut i = 0;
        while i < src.len() {
            let mut next: Option<(usize, &str)> = None;
            for marker in markers {
                if let Some(at) = src[i..].find(marker) {
                    let start = i + at;
                    if next.map(|(pos, _)| start < pos).unwrap_or(true) {
                        next = Some((start, marker));
                    }
                }
            }
            let Some((start, marker)) = next else {
                break;
            };
            i = start + marker.len();
            // Only the field type `&'static str` is not a phrase. A marker
            // that names a constant is a phrase the table must still hold.
            if let Some(text) = string_after(&src[start..], marker) {
                found.push((marker, text));
            } else {
                let after = skip_ws(&src[start..], marker.len());
                assert!(
                    src[start + after..].starts_with("&'static str"),
                    "{marker} is not a string literal"
                );
            }
        }
        found
    }

    fn phrase_pairs() -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        let mut indirect = Vec::new();
        for (name, text) in sources() {
            let text = without_test_items(text);
            for (literal, signature) in calls(&text, "tr") {
                match literal {
                    Some(pair) => pairs.push(pair),
                    None => {
                        assert!(
                            INDIRECT.contains(&signature.as_str()),
                            "{name} indirect {signature}"
                        );
                        indirect.push(signature);
                    }
                }
            }
            if name == "explain.rs" {
                for (literal, signature) in calls(&text, "with_diagnostics") {
                    let Some(pair) = literal else {
                        panic!("with_diagnostics is not a phrase: {signature}");
                    };
                    pairs.push(pair);
                }
                let english =
                    string_after(&text, "const SEND_DIAGNOSTICS: (&str, &str) = (").unwrap();
                let after_english = text
                    .find("const SEND_DIAGNOSTICS: (&str, &str) = (")
                    .unwrap();
                let (_, next) = decode_string(
                    &text,
                    text[after_english..].find('"').unwrap() + after_english,
                )
                .unwrap();
                let russian = decode_string(&text, text[next..].find('"').unwrap() + next)
                    .unwrap()
                    .0;
                pairs.push((english, russian));
            }
        }
        for marker in INDIRECT {
            assert!(indirect.iter().any(|got| got == marker), "missing {marker}");
        }
        let completion = without_test_items(include_str!("bin/host/install_completion.rs"));
        let fields = alert_fields(&completion);
        assert_eq!(fields.len() % 4, 0, "{}", fields.len());
        for chunk in fields.chunks(4) {
            assert_eq!(chunk[0].0, "title_en:");
            assert_eq!(chunk[1].0, "title_ru:");
            assert_eq!(chunk[2].0, "body_en:");
            assert_eq!(chunk[3].0, "body_ru:");
            pairs.push((chunk[0].1.clone(), chunk[1].1.clone()));
            pairs.push((chunk[2].1.clone(), chunk[3].1.clone()));
        }
        assert!(pairs.len() > 300, "{}", pairs.len());
        pairs
    }

    #[test]
    fn every_window_phrase_has_english_spanish_and_russian() {
        let pairs = phrase_pairs();
        let missing: Vec<_> = pairs
            .iter()
            .map(|(english, _)| english)
            .filter(|english| spanish(english).is_none())
            .collect();
        assert!(missing.is_empty(), "missing translations: {missing:?}");
        let mut used = std::collections::HashSet::new();
        for (english, russian) in &pairs {
            let spanish = spanish(english).unwrap_or_else(|| panic!("missing {english:?}"));
            for text in [english.as_str(), spanish, russian.as_str()] {
                assert!(!text.trim().is_empty(), "{english:?}");
            }
            assert_ne!(spanish, english, "{english:?}");
            assert_eq!(placeholders(english), placeholders(spanish), "{english:?}");
            assert_eq!(placeholders(english), placeholders(russian), "{english:?}");
            if cyrillic(spanish) {
                assert!(cyrillic(english), "{spanish:?}");
            }
            used.insert(english.as_str());
        }
        let unused: Vec<_> = EN_ES
            .iter()
            .filter(|(english, _)| !used.contains(english) && !STAGES.contains(english))
            .map(|(english, _)| *english)
            .collect();
        assert!(unused.is_empty(), "unused translations: {unused:?}");
        for (english, spanish) in EN_ES {
            assert!(!spanish.trim().is_empty());
            assert_eq!(placeholders(english), placeholders(spanish), "{english:?}");
            // "que invita" with the device as subject names the inviter.
            // The handoff names the device you invite ("que usted invita").
            assert!(!spanish.contains("dispositivo que invita"), "{english:?}");
            if english.contains("the person who invited you") {
                assert!(spanish.contains("quien le invitó"), "{english:?}");
            }
            if english.contains("you received") {
                assert!(
                    spanish.contains("que recibió") || spanish.contains("que le envió"),
                    "{english:?}"
                );
            }
            if english.contains("device you invite") {
                assert!(spanish.contains("que usted invita"), "{spanish}");
            }
            if english.contains("receiving this invitation") {
                assert!(spanish.contains("que recibe esta invitación"), "{spanish}");
            }
            if english.contains("This Mac is joining") {
                assert!(
                    spanish.contains("Este Mac se está uniendo a él"),
                    "{spanish}"
                );
            }
            if english.contains("to join this Mac") {
                assert!(spanish.contains("para unir este Mac"), "{spanish}");
            }
            if *english == "Connecting this device" {
                assert_eq!(*spanish, "Conectando este dispositivo");
            }
            if english.contains("connect to the server") {
                assert!(spanish.contains("conectar con el servidor"), "{spanish}");
            }
        }
        let mut previous = "";
        for (english, _) in EN_ES {
            assert!(*english > previous, "unsorted {english:?}");
            previous = english;
        }
    }

    #[test]
    fn spanish_stage_titles_are_the_library_english_titles() {
        let source = include_str!("../../../../aegis-provision/src/text.rs");
        for title in STAGES {
            assert!(source.contains(&format!("\"{title}\"")), "{title}");
            let translated = spanish(title).unwrap_or_else(|| panic!("{title}"));
            assert_ne!(translated, *title);
        }
    }

    #[test]
    fn an_unknown_phrase_has_no_spanish_entry() {
        assert!(spanish("not a window phrase").is_none());
    }

    #[test]
    fn a_field_declaration_is_not_a_window_phrase() {
        let fields =
            alert_fields("struct Alert { title_en: &'static str, body_en: &'static str, }");
        assert!(fields.is_empty(), "{fields:?}");
    }

    #[test]
    #[should_panic(expected = "is not a string literal")]
    fn a_warning_field_must_be_a_string_literal() {
        let _ = alert_fields("title_en: SAVED_TITLE,");
    }
}
