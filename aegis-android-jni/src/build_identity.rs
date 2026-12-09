//! Native provenance retained even when the release library is stripped.
static COMMIT: &str = concat!(env!("AEGIS_BUILD_GIT_SHA"), "\0");

#[no_mangle]
pub extern "C" fn aegis_android_build_commit() -> *const std::ffi::c_char {
    COMMIT.as_ptr().cast()
}

#[cfg(test)]
#[path = "build_identity_tests.rs"]
mod tests;
