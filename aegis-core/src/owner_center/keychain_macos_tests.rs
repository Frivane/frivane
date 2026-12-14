use super::keychain_macos::{add_options, ThisDeviceKeychain};
use super::{Error, OwnerKey, OwnerKeyStore};
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::string::CFString;
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrSynchronizable, kSecUseDataProtectionKeychain,
};

fn value(pairs: &[(CFString, CFType)], key: CFString) -> Option<CFType> {
    pairs
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value.clone())
}

#[test]
fn add_query_is_this_device_only_and_never_synchronized() {
    let options = add_options("io.aegis.owner-center.test", "owner-test").unwrap();
    #[allow(deprecated)]
    let pairs = &options.query;
    // SAFETY: неизменяемые константы CFString из Security.framework.
    let (sync, protected, access) = unsafe {
        (
            CFString::wrap_under_get_rule(kSecAttrSynchronizable),
            CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
            CFString::wrap_under_get_rule(kSecAttrAccessControl),
        )
    };
    let sync = value(pairs, sync).and_then(|v| v.downcast::<CFBoolean>());
    assert_eq!(sync.map(bool::from), Some(false));
    let protected = value(pairs, protected).and_then(|v| v.downcast::<CFBoolean>());
    assert_eq!(protected.map(bool::from), Some(true));
    assert!(value(pairs, access).is_some());
}

/// Настоящая связка, запуск только явно: `AEGIS_OWNER_KEYCHAIN_LIVE_TEST=1`.
/// Связка с защитой данных одна на пользователя, отдельным файлом её не
/// создать. Без права на неё (неподписанный тест) ожидается ровно типовой отказ
/// и никакой записи в старую файловую связку — то есть без тихого перехода.
/// С правом — запись, сверка атрибутов «только этот компьютер», удаление.
#[test]
fn live_keychain_round_trip_when_explicitly_enabled() {
    if std::env::var_os("AEGIS_OWNER_KEYCHAIN_LIVE_TEST").is_none() {
        return;
    }
    let service = format!("io.aegis.owner-center.test-{}", std::process::id());
    let keychain = ThisDeviceKeychain::with_service(&service);
    let group = OwnerKey::generate().unwrap().group_id().unwrap();
    let account = format!("owner-{}", group.as_str());
    match keychain.insert_new(&group, b"live test secret") {
        Ok(()) => {
            eprintln!("owner keychain live: written, this-device-only attributes verified");
            let outcome = (
                keychain.insert_new(&group, b"other"),
                keychain.load(&group).map(|value| value.map(|v| v.to_vec())),
            );
            let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
                &service, &account,
            );
            options.use_protected_keychain();
            security_framework::passwords::delete_generic_password_options(options).unwrap();
            assert_eq!(outcome.0, Err(Error::Exists));
            assert_eq!(outcome.1, Ok(Some(b"live test secret".to_vec())));
        }
        Err(error) => {
            eprintln!("owner keychain live: refused with {error:?}");
            // Если SecItemAdd прошёл, а сверка атрибутов — нет, не оставлять запись.
            let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
                &service, &account,
            );
            options.use_protected_keychain();
            let _ = security_framework::passwords::delete_generic_password_options(options);
            assert_eq!(error, Error::Store("keychain_this_device_unavailable"));
        }
    }
    let legacy = security_framework::passwords::get_generic_password(&service, &account);
    assert_eq!(
        legacy.err().map(|e| e.code()),
        Some(-25300),
        "legacy keychain must stay empty"
    );
}
