//! Spanish sentences shared by native own-server screens.
use super::{ErrorCode, Stage};

pub(super) fn stage_title(stage: Stage) -> &'static str {
    match stage {
        Stage::Connecting => "Conectando",
        Stage::Checking => "Comprobando el servidor",
        Stage::Installing => "Instalando",
        Stage::Configuring => "Configurando la protección",
        Stage::Enrolling => "Conectando este dispositivo",
    }
}

pub(super) fn invitation_next(kind: &str, id: &str) -> String {
    match kind {
        "invite_cancelled" => format!("Se ha cancelado la invitación. El identificador (ID) {id} queda invalidado de forma permanente. Repita la operación con el mismo paquete y un identificador nuevo."),
        "invite_manual" => format!("No se ha confirmado la cancelación de la invitación. Compruebe el ID {id} en el servidor. Si el dispositivo ya funciona, no lo revoque. Si la invitación aún no se ha usado, cancélela en el servidor y repita la operación con el mismo paquete y un identificador nuevo.\nPara comprobarlo: aegis-server own-server devices\nPara cancelar la invitación sin usar: aegis-server device --registry /var/lib/aegis-own/registry.json cancel-enrollment --authority-config /etc/aegis-own/authority.toml --device-id={id}"),
        _ => "No se ha creado ninguna invitación. Créela de nuevo con la opción habitual de invitar a otro dispositivo.".to_owned(),
    }
}

pub(super) fn sentence(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::EmptyHost => "Introduzca la dirección del servidor.",
        ErrorCode::BadPort => "Use un puerto entre 1 y 65535. Los puertos de SSH, protección y conexión de dispositivos deben ser distintos.",
        ErrorCode::EmptyUser => "Introduzca el nombre de usuario.",
        ErrorCode::AuthMissing => "Introduzca una contraseña o una clave privada.",
        ErrorCode::AuthAmbiguous => "Introduzca una contraseña o una clave privada, pero no ambas.",
        ErrorCode::KeyInvalid => "No se pudo leer la clave privada. Elija de nuevo el archivo de clave.",
        ErrorCode::KeyEncrypted => "La clave está cifrada. Introduzca su frase de contraseña.",
        ErrorCode::KeyPassphrase => "La frase de contraseña de la clave no es correcta. Compruébela e inténtelo de nuevo.",
        ErrorCode::KeyUnsupported => "Esta clave no es compatible. Use una clave Ed25519, ECDSA o RSA.",
        ErrorCode::HostKeyRejected => "Conexión cancelada: no se confirmó la clave del servidor.",
        ErrorCode::HostKeyMismatch => "La clave del servidor no coincide con la huella guardada. Se ha detenido la conexión. Compruebe la clave con el propietario del servidor.",
        ErrorCode::HostKeyUnconfirmed => "Compruebe la huella de la clave del servidor y confírmela para continuar.",
        ErrorCode::HostKeyCertificate => "El servidor ofrece un certificado SSH. Use una clave de servidor normal; los certificados SSH no son compatibles.",
        ErrorCode::ConnectFailed => "No se pudo conectar con el servidor. Compruebe la dirección y la conexión a internet e inténtelo de nuevo.",
        ErrorCode::AuthFailed => "El servidor rechazó la contraseña o la clave. Compruebe los datos de acceso e inténtelo de nuevo.",
        ErrorCode::SudoRequired => "Inicie sesión como root o con un usuario que pueda usar sudo.",
        ErrorCode::SudoPasswordRequired => "sudo necesita una contraseña. Inicie sesión con contraseña o permita sudo sin contraseña.",
        ErrorCode::SudoFailed => "sudo rechazó la contraseña. Compruébela e inténtelo de nuevo.",
        ErrorCode::OsUnsupported => "Se necesita Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12 o Debian 13.",
        ErrorCode::ArchUnsupported => "Se necesita un servidor x86_64 o aarch64. Elija un servidor con una de estas arquitecturas.",
        ErrorCode::SystemdRequired => "El servidor necesita systemd, que gestiona los servicios en Ubuntu y Debian.",
        ErrorCode::DiskFull => "No hay suficiente espacio libre en el servidor. Libere al menos 1 GiB e inténtelo de nuevo.",
        ErrorCode::PortBusy => "Un puerto necesario ya está ocupado. Libérelo en el servidor e inténtelo de nuevo.",
        ErrorCode::UdpPortBusy => "El puerto UDP para QUIC está ocupado. Libérelo en el servidor e inténtelo de nuevo.",
        ErrorCode::ToolMissing => "Falta openssl o python3 en el servidor. Instálelos desde los paquetes del sistema.",
        ErrorCode::PackagesUnavailable => "No se pudo instalar nftables en el servidor. Compruebe el acceso a los paquetes del sistema e inténtelo de nuevo.",
        ErrorCode::ExistingChoiceRequired => "Frivane ya está en este servidor. Elija actualizarlo o usarlo tal como está.",
        ErrorCode::ExistingCancelled => "Instalación cancelada.",
        ErrorCode::UnmanagedInstall => "Se ha encontrado otra instalación de Frivane en el servidor. Este instalador no la modificará.",
        ErrorCode::PackageInvalid => "El paquete del servidor está dañado. Pida un paquete nuevo.",
        ErrorCode::PackageSignature => "No se pudo confirmar la firma del paquete. Pida un paquete válido a quien se lo proporcionó.",
        ErrorCode::PackageArch => "El paquete no es compatible con la arquitectura de este servidor. Pida el paquete adecuado.",
        ErrorCode::RemoteFailed => "El instalador se detuvo en el servidor. Guarde el registro y envíelo a quien le proporcionó Frivane.",
        ErrorCode::RollbackFailed => "No se pudo eliminar la instalación incompleta. Pida al propietario que compruebe el servidor antes de volver a instalar.",
        ErrorCode::UpdateRollbackFailed => "No se aplicó la actualización. El servidor anterior sigue instalado, pero no se pudo iniciar. Pida al propietario que lo revise antes de continuar.",
        ErrorCode::ForeignJournal => "Queda un registro de un intento anterior en el servidor. Primero hay que restaurar el servidor anterior.",
        ErrorCode::UfwSshNotAllowed => "No se pudo confirmar que UFW permite esta sesión SSH. Permita el puerto SSH con el comando de los detalles e inténtelo de nuevo.",
        ErrorCode::UpdateRegistryIncompatible => "El formato del registro no es compatible con el servidor anterior. Hace falta una migración explícita. Los servicios restaurados no podrán iniciarse hasta superar la comprobación.",
        ErrorCode::RegistryMaintenanceUnavailable => "Esta versión del servidor no permite mantener los archivos privados del registro. Realice el mantenimiento con un ejecutable de servidor nuevo y de confianza e inténtelo de nuevo. Restaurar la versión anterior también requiere comprobar el registro.",
        ErrorCode::UpdateProfileChanged => profile_advice(None),
        ErrorCode::LegacyJournal => "Un registro antiguo contiene copias de seguridad sin sumas de comprobación. Hace falta una recuperación manual o confirmar la eliminación del servidor.",
        ErrorCode::CommitApplied => "Los cambios pueden haberse aplicado en el servidor, pero no se ha confirmado el final. Siga el paso de recuperación indicado antes de intentar reinstalar.",
        ErrorCode::StateRecoveryFailed => "El servidor no pudo guardar el estado de una actualización anterior: el disco está lleno o es de solo lectura. Este intento no se aplicó y sigue funcionando la configuración anterior. Libere espacio en el servidor e inténtelo de nuevo.",
        ErrorCode::Busy => "Hay una instalación, actualización o eliminación de Frivane en curso en el servidor. Espere hasta 10 minutos e inténtelo de nuevo.",
        ErrorCode::RunSuperseded => "Después de este intento se inició otra instalación o actualización de Frivane en el servidor. Este intento se detuvo sin cambiar nada. Repítalo cuando termine el otro.",
        ErrorCode::CommitTimeout => "El servidor no respondió a tiempo; puede que la instalación aún esté terminando. Espere hasta 10 minutos e inténtelo de nuevo. Mientras siga en curso, el nuevo intento indicará que el servidor está ocupado.",
        ErrorCode::EnrollFailed => "No se pudo conectar este dispositivo. Inténtelo de nuevo con la invitación.",
        ErrorCode::AuthorityNotReady => "El servidor no respondió a tiempo. No se emitió ninguna invitación. Inténtelo de nuevo.",
        ErrorCode::ConfirmationRequired => "Confirme la eliminación del servidor para continuar.",
        ErrorCode::PasswordInvalid => "La contraseña está vacía, es demasiado larga o contiene caracteres no permitidos. Compruébela e inténtelo de nuevo.",
        ErrorCode::Internal => "Error interno de instalación. Guarde el registro y envíelo a quien le proporcionó Frivane.",
    }
}

pub(super) fn profile_advice(marker: Option<&str>) -> &'static str {
    use super::update_profile_advice::{INCOMPATIBLE, INCOMPLETE, PREPARED};
    match marker {
        Some(INCOMPATIBLE | INCOMPLETE) => "Este paquete no pudo demostrar su compatibilidad con la configuración del servidor o devolvió un plan incompleto. Repetir el mismo paquete no resuelve la causa. No hay migración automática: use un paquete compatible verificado o una migración manual aprobada por separado que conserve el estado de seguridad. owner-update-recover restaura el P0 guardado; no realiza una migración. No restablezca los niveles mínimos de seguridad ni reinstale sin comprobar el estado.",
        Some(PREPARED) => "Falló la segunda comprobación del perfil después de iniciar la preparación. Puede que ya se hayan guardado una reserva del paquete, una época del registro y un registro de conservación de P0. Primero compruebe aegis-server own-server owner-update-status. Conserve el paquete firmado exacto e investigue el rechazo. Antes de continuar con ese paquete o restaurar el P0 guardado, compruebe el estado. No elimine los registros ni restablezca los niveles mínimos de seguridad.",
        _ => "Falló la comprobación del perfil de actualización y se desconoce la etapa del rechazo. No se ha confirmado que el servidor siga sin cambios. Primero compruebe el estado con aegis-server own-server owner-update-status y repita la comprobación de compatibilidad. Si no es compatible, repetir no basta: no hay migración automática. No restablezca los niveles mínimos de seguridad.",
    }
}
