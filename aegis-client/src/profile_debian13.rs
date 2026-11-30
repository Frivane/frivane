//! Фасад узкого Rust-профиля Debian. Общий transport сюда не втягивается.
use std::io::Write;
use std::path::PathBuf;

#[derive(clap::Args, Clone, Debug)]
pub struct Args {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(clap::Subcommand, Clone, Debug)]
pub enum Action {
    Version,
    #[command(disable_help_flag = true)]
    Policy(Policy),
    Collect(Program),
    Inspect(Inspect),
    VerifyArchive(Archive),
    PrepareArchive(Archive),
}

#[derive(clap::Args, Clone, Debug)]
pub struct Policy {
    #[arg(required=true,trailing_var_arg=true,allow_hyphen_values=true,num_args=1..)]
    pub arguments: Vec<String>,
}

#[derive(clap::Args, Clone, Debug)]
pub struct Program {
    #[arg(long)]
    pub gate: PathBuf,
    #[arg(long)]
    pub gate_sha256: String,
}
#[derive(clap::Args, Clone, Debug)]
pub struct Inspect {
    #[command(flatten)]
    pub program: Program,
    #[arg(long)]
    pub before: PathBuf,
}
#[derive(clap::Args, Clone, Debug)]
pub struct Archive {
    #[command(flatten)]
    pub inspect: Inspect,
    #[arg(long)]
    pub image: PathBuf,
    #[arg(long)]
    pub kernel: String,
    #[arg(long)]
    pub generation: String,
}

fn pair(arguments: &mut Vec<String>, flag: &str, value: &std::ffi::OsStr) -> Result<(), String> {
    arguments.push(flag.into());
    arguments.push(
        value
            .to_str()
            .ok_or("Путь профиля должен быть UTF-8.")?
            .into(),
    );
    Ok(())
}

pub fn arguments(args: &Args) -> Result<Vec<String>, String> {
    let (name, program, before, archive) = match &args.action {
        Action::Version => return Ok(vec!["version".into()]),
        Action::Policy(options) => {
            return Ok([vec!["policy".into()], options.arguments.clone()].concat())
        }
        Action::Collect(program) => ("collect", program, None, None),
        Action::Inspect(inspect) => ("inspect", &inspect.program, Some(&inspect.before), None),
        Action::VerifyArchive(archive) => (
            "verify-archive",
            &archive.inspect.program,
            Some(&archive.inspect.before),
            Some(archive),
        ),
        Action::PrepareArchive(archive) => (
            "prepare-archive",
            &archive.inspect.program,
            Some(&archive.inspect.before),
            Some(archive),
        ),
    };
    let mut arguments = vec![name.into()];
    pair(&mut arguments, "--gate", program.gate.as_os_str())?;
    pair(
        &mut arguments,
        "--gate-sha256",
        program.gate_sha256.as_ref(),
    )?;
    if let Some(before) = before {
        pair(&mut arguments, "--before", before.as_os_str())?;
    }
    if let Some(archive) = archive {
        pair(&mut arguments, "--image", archive.image.as_os_str())?;
        pair(&mut arguments, "--kernel", archive.kernel.as_ref())?;
        pair(&mut arguments, "--generation", archive.generation.as_ref())?;
    }
    Ok(arguments)
}

pub fn run(args: &Args) -> Result<(), String> {
    let output = aegis_boot_policy::debian13::command::run(&arguments(args)?)
        .map_err(|error| serde_json::to_string(&error).unwrap_or_else(|_| error.to_string()))?;
    std::io::stdout()
        .lock()
        .write_all(&output.bytes)
        .map_err(|_| "Не удалось записать квитанцию профиля.".into())
}
