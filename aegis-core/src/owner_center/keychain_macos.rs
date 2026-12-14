//! Связка ключей macOS «только этот компьютер» для ключа владельца.
//!
//! `keyring` (apple-native) пишет в старую файловую связку: она не уходит в
//! iCloud, но не умеет «только это устройство» и переносится вместе с системой.
//! Здесь — связка с защитой данных, `kSecAttrSynchronizable = false` и
//! `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. Запись — только добавление
//! (`SecItemAdd`), существующий элемент не обновляется. После записи и при
//! каждом чтении атрибуты сверяются. Программе нужна подпись с правом на эту
//! связку; без неё — отказ, а не тихий переход на файл.
use super::{Error, GroupId, OwnerKeyStore, Result};
use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{CloudSync, ItemClass, ItemSearchOptions, Limit};
use security_framework::passwords::{generic_password, PasswordOptions};
use security_framework_sys::item::kSecValueData;
use zeroize::Zeroizing;

const SERVICE: &str = "io.aegis.owner-center";
const LABEL: &str = "Frivane owner key";
const ITEM_NOT_FOUND: i32 = -25300;
const DUPLICATE_ITEM: i32 = -25299;
const MISSING_ENTITLEMENT: i32 = -34018;
/// Значение атрибута `pdmn` для `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
const THIS_DEVICE_WHEN_UNLOCKED: &str = "aku";
const PROTECTION_ATTRIBUTE: &str = "pdmn";

pub struct ThisDeviceKeychain {
    service: String,
}

impl ThisDeviceKeychain {
    pub fn new() -> Self {
        Self {
            service: SERVICE.to_owned(),
        }
    }

    #[cfg(test)]
    pub(super) fn with_service(service: &str) -> Self {
        Self {
            service: service.to_owned(),
        }
    }

    fn read(&self, account: &str, synchronized: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match generic_password(read_options(&self.service, account, synchronized)) {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(error) if error.code() == ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(status(error)),
        }
    }

    /// Ровно один элемент, вне синхронизируемого хранилища, «только это устройство».
    fn verify_attributes(&self, account: &str) -> Result<()> {
        let results = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(&self.service)
            .account(account)
            .cloud_sync(CloudSync::MatchSyncNo)
            .ignore_legacy_keychains()
            .load_attributes(true)
            .limit(Limit::All)
            .search()
            .map_err(status)?;
        let [result] = results.as_slice() else {
            return Err(Error::Store("keychain_item_count"));
        };
        let attributes = result
            .simplify_dict()
            .ok_or(Error::Store("keychain_attributes"))?;
        if attributes.get(PROTECTION_ATTRIBUTE).map(String::as_str)
            != Some(THIS_DEVICE_WHEN_UNLOCKED)
        {
            return Err(Error::Store("keychain_not_this_device_only"));
        }
        Ok(())
    }
}

impl Default for ThisDeviceKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerKeyStore for ThisDeviceKeychain {
    fn load(&self, group: &GroupId) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let account = account(group);
        // Копия в синхронизируемом хранилище — чужая или ошибочная запись.
        if self.read(&account, true)?.is_some() {
            return Err(Error::Store("keychain_synchronized_item"));
        }
        let value = self.read(&account, false)?;
        if value.is_some() {
            self.verify_attributes(&account)?;
        }
        Ok(value)
    }

    fn insert_new(&self, group: &GroupId, secret: &[u8]) -> Result<()> {
        let account = account(group);
        let options = add_options(&self.service, &account)?;
        #[allow(deprecated)]
        let mut pairs = options.query;
        // SAFETY: kSecValueData — неизменяемая константа CFString из Security.framework.
        let key = unsafe { CFString::wrap_under_get_rule(kSecValueData) };
        pairs.push((key, CFData::from_buffer(secret).into_CFType()));
        let dictionary = CFDictionary::from_CFType_pairs(&pairs);
        // Только SecItemAdd: обновления существующего элемента здесь нет.
        #[allow(deprecated)]
        security_framework::item::add_item(dictionary.to_untyped()).map_err(status)?;
        self.verify_attributes(&account)
    }
}

fn account(group: &GroupId) -> String {
    format!("owner-{}", group.as_str())
}

/// Запрос на добавление. Отдельно, чтобы тест проверил атрибуты без связки.
pub(super) fn add_options(service: &str, account: &str) -> Result<PasswordOptions> {
    let mut options = PasswordOptions::new_generic_password(service, account);
    options.use_protected_keychain();
    options.set_access_synchronized(Some(false));
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        0,
    )
    .map_err(|_| Error::Store("keychain_access_control"))?;
    options.set_access_control(access);
    options.set_label(LABEL);
    Ok(options)
}

fn read_options(service: &str, account: &str, synchronized: bool) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(service, account);
    options.use_protected_keychain();
    options.set_access_synchronized(Some(synchronized));
    options
}

fn status(error: security_framework::base::Error) -> Error {
    match error.code() {
        DUPLICATE_ITEM => Error::Exists,
        MISSING_ENTITLEMENT => Error::Store("keychain_this_device_unavailable"),
        _ => Error::Store("keychain_failed"),
    }
}
