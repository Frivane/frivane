use super::*;

#[test]
fn native_provenance_retains_the_exact_build_commit() {
    assert_eq!(COMMIT.as_bytes().last(), Some(&0));
    assert_eq!(&COMMIT[..COMMIT.len() - 1], env!("AEGIS_BUILD_GIT_SHA"));
    assert_eq!(aegis_android_build_commit().cast::<u8>(), COMMIT.as_ptr());
}
