use std::io;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "boot policy runtime requires Linux",
    )
}

pub fn provision(_: i32, _: &str, _: &str, _: bool) -> io::Result<()> {
    Err(unsupported())
}
pub fn restore(_: i32, _: &str, _: bool) -> io::Result<()> {
    Err(unsupported())
}
pub fn verify() -> io::Result<()> {
    Err(unsupported())
}
pub fn probe_source(_: i32, _: &str) -> io::Result<()> {
    Err(unsupported())
}
pub fn exec_admission(_: i32) -> io::Result<()> {
    Err(unsupported())
}
pub fn admit_bound(_: i32, _: Option<i32>) -> io::Result<()> {
    Err(unsupported())
}
pub fn recheck_held(_: [i32; 4], _: &str) -> io::Result<()> {
    Err(unsupported())
}
pub fn wait_native_writer(_: i32) -> io::Result<bool> {
    Err(unsupported())
}
