//! The certificate that signed the installed own-driver catalog. Only
//! `client uninstall --remove-driver-certificate` uses it: it takes exactly that
//! certificate out of the machine's Root and TrustedPublisher stores, where the
//! user put it by hand (guide, section "Own driver (test mode)"). Nothing is
//! removed without the flag, and a signer that is not a self-signed test
//! certificate is never removed.
use super::*;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertCompareCertificateName, CertCompareIntegerBlob,
    CertCreateCertificateContext, CertDeleteCertificateFromStore, CertFindCertificateInStore,
    CertFreeCTLContext, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertOpenStore, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_CONTEXT,
    CERT_FIND_SHA1_HASH, CERT_INFO, CERT_QUERY_CONTENT_CTL, CERT_QUERY_CONTENT_FLAG_CTL,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
    CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CMSG_CERT_COUNT_PARAM, CMSG_CERT_PARAM,
    CMSG_SIGNER_CERT_INFO_PARAM, CRYPT_INTEGER_BLOB, CTL_CONTEXT, HCERTSTORE, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
const STORES: [&str; 2] = ["Root", "TrustedPublisher"];

/// SHA-1 thumbprint of the certificate that signed `catalog`, the form
/// `certutil` and the certificate stores use.
pub(super) fn signer(catalog: &Path) -> Result<[u8; 20], WinctlError> {
    let path: Vec<u16> = catalog.as_os_str().encode_wide().chain([0]).collect();
    let (mut encoding, mut content, mut format) = (0, 0, 0);
    let mut store: HCERTSTORE = ptr::null_mut();
    let mut message = ptr::null_mut();
    let mut context = ptr::null_mut();
    let found = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_CTL | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut encoding,
            &mut content,
            &mut format,
            &mut store,
            &mut message,
            &mut context,
        )
    };
    if found == 0 {
        return Err(invalid("the driver catalog is not a signed catalog"));
    }
    // A catalog arrives as a CTL; its signed message belongs to the CTL.
    let ctl = (content == CERT_QUERY_CONTENT_CTL).then_some(context as *const CTL_CONTEXT);
    let msg = match ctl {
        Some(ctl) if !ctl.is_null() => unsafe { (*ctl).hCryptMsg },
        _ => message,
    };
    let result = thumbprint_of_signer(msg);
    unsafe {
        if let Some(ctl) = ctl.filter(|ctl| !ctl.is_null()) {
            CertFreeCTLContext(ctl);
        }
        if !message.is_null() {
            CryptMsgClose(message);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
    }
    result
}

fn thumbprint_of_signer(msg: *mut core::ffi::c_void) -> Result<[u8; 20], WinctlError> {
    if msg.is_null() {
        return Err(invalid("the driver catalog has no signer"));
    }
    let mut size = 0u32;
    if unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_CERT_INFO_PARAM,
            0,
            ptr::null_mut(),
            &mut size,
        )
    } == 0
    {
        return Err(invalid("the driver catalog has no signer"));
    }
    // u64 keeps CERT_INFO aligned inside the buffer.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<CERT_INFO>();
    if unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, info.cast(), &mut size) } == 0
    {
        return Err(invalid("the driver catalog signer was not read"));
    }
    // The signer names its certificate by issuer and serial number; the
    // certificate itself travels inside the signed message (15.12, os3: the
    // store Windows hands out with a catalog CTL did not hold it).
    let signer = unsafe { &*info };
    let cert = embedded_certificate(msg, |cert| unsafe {
        let candidate = &*(*cert).pCertInfo;
        CertCompareCertificateName(ENCODING, &candidate.Issuer, &signer.Issuer) != 0
            && CertCompareIntegerBlob(&candidate.SerialNumber, &signer.SerialNumber) != 0
    })?;
    let result = self_signed_thumbprint(cert);
    unsafe { CertFreeCertificateContext(cert) };
    result
}

/// The first certificate carried in `msg` that `wanted` accepts. The caller
/// frees the returned context.
fn embedded_certificate(
    msg: *mut core::ffi::c_void,
    wanted: impl Fn(*const CERT_CONTEXT) -> bool,
) -> Result<*const CERT_CONTEXT, WinctlError> {
    let mut count = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    if unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_CERT_COUNT_PARAM,
            0,
            (&mut count as *mut u32).cast(),
            &mut size,
        )
    } == 0
    {
        return Err(invalid("the driver catalog certificates were not read"));
    }
    for index in 0..count {
        let mut size = 0u32;
        if unsafe { CryptMsgGetParam(msg, CMSG_CERT_PARAM, index, ptr::null_mut(), &mut size) } == 0
        {
            continue;
        }
        let mut encoded = vec![0u8; size as usize];
        if unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_CERT_PARAM,
                index,
                encoded.as_mut_ptr().cast(),
                &mut size,
            )
        } == 0
        {
            continue;
        }
        let cert = unsafe { CertCreateCertificateContext(ENCODING, encoded.as_ptr(), size) };
        if cert.is_null() {
            continue;
        }
        if wanted(cert) {
            return Ok(cert);
        }
        unsafe { CertFreeCertificateContext(cert) };
    }
    Err(invalid(
        "the driver catalog does not carry its signing certificate",
    ))
}

fn self_signed_thumbprint(cert: *const CERT_CONTEXT) -> Result<[u8; 20], WinctlError> {
    let info = unsafe { &*(*cert).pCertInfo };
    // A Microsoft-signed catalog has a publisher certificate under a root;
    // removing anything for it could break other drivers.
    if unsafe { CertCompareCertificateName(ENCODING, &info.Subject, &info.Issuer) } == 0 {
        return Err(invalid(
            "the driver is not signed by a self-signed test certificate; no certificate was removed",
        ));
    }
    let mut hash = [0u8; 20];
    let mut size = hash.len() as u32;
    if unsafe {
        CertGetCertificateContextProperty(
            cert,
            CERT_SHA1_HASH_PROP_ID,
            hash.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
        || size != 20
    {
        return Err(invalid("the driver certificate thumbprint was not read"));
    }
    Ok(hash)
}

/// Remove every copy of the certificate with `thumbprint` from the machine's
/// Root and TrustedPublisher stores. Returns how many went from each.
pub(super) fn remove(thumbprint: &[u8; 20]) -> Result<Value, WinctlError> {
    let mut removed = serde_json::Map::new();
    for name in STORES {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                wide.as_ptr().cast(),
            )
        };
        if store.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let blob = CRYPT_INTEGER_BLOB {
            cbData: 20,
            pbData: thumbprint.as_ptr().cast_mut(),
        };
        let mut count = 0u32;
        let outcome = loop {
            let cert = unsafe {
                CertFindCertificateInStore(
                    store,
                    ENCODING,
                    0,
                    CERT_FIND_SHA1_HASH,
                    (&blob as *const CRYPT_INTEGER_BLOB).cast(),
                    ptr::null(),
                )
            };
            if cert.is_null() {
                break Ok(());
            }
            // Deleting also frees the context.
            if unsafe { CertDeleteCertificateFromStore(cert) } == 0 {
                break Err(std::io::Error::last_os_error());
            }
            count += 1;
        };
        unsafe { CertCloseStore(store, 0) };
        outcome?;
        removed.insert(name.into(), json!(count));
    }
    Ok(json!({"thumbprint_sha1": hex(thumbprint), "removed": removed}))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}
