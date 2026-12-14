//! `aegis-provision group`: the owner's group center and the install of a
//! group of servers. The owner key stays in `--directory` on this machine.
use aegis_core::owner_center::{
    BackupPassword, CenterDraft, GroupId, GroupPolicy, OwnerCenter, PrivateFileStore,
};
use aegis_provision::group_install::HostSpec;
use aegis_provision::group_install::{
    distribute, install_group, verified_server, GroupError, GroupRequest, HostState, HostsFile,
    ListFiles,
};
use aegis_provision::group_issued::Issued;
use aegis_provision::group_lifecycle::{
    add_to_group, deliver_removal, listed_ids, missing_members, plan_removal, remove_group,
    update_group, AddRequest, HostChange,
};
use aegis_provision::Lang;
use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct GroupArgs {
    /// Private owner key directory (absolute). Never copied to any server.
    #[arg(long)]
    directory: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make the owner key, write and check its encrypted backup, print the
    /// group id.
    CenterInit {
        /// New file for the encrypted backup copy.
        #[arg(long)]
        backup: PathBuf,
        /// File with the backup password.
        #[arg(long)]
        password_file: PathBuf,
    },
    /// Install every server of the hosts file as one group.
    Install {
        #[arg(long)]
        group: String,
        /// JSON: {"servers": [{server_id, host, port, user, identity_file,
        /// fingerprint, listen, advertise?, outer_name, inner_name}]}.
        #[arg(long)]
        hosts: PathBuf,
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        /// Device slot names for the first invitations.
        #[arg(long = "slot")]
        slots: Vec<String>,
        /// New directory for the lists, the CA files, the invitations and
        /// the report.
        #[arg(long)]
        out: PathBuf,
    },
    /// Resend the CA files and both lists saved by `install` to hosts that
    /// were installed without them. No reinstall.
    Distribute {
        #[arg(long)]
        group: String,
        #[arg(long)]
        hosts: PathBuf,
        /// The `install --out` directory.
        #[arg(long)]
        from: PathBuf,
        /// Only these server ids (default: every host in the file).
        #[arg(long = "only")]
        only: Vec<String>,
    },
    /// Replace the server binary on every host, one at a time; a host that
    /// does not stay up gets its old binary back and the rollout stops.
    Update {
        #[arg(long)]
        group: String,
        #[arg(long)]
        hosts: PathBuf,
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long = "only")]
        only: Vec<String>,
        /// Allow a build lower than the installed one.
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Take servers out of the group: the next revision of both lists, signed
    /// here, goes to the other hosts, then the named hosts are wiped.
    Remove {
        #[arg(long)]
        group: String,
        /// Every host of the group, the removed ones included.
        #[arg(long)]
        hosts: PathBuf,
        /// Directory with the owner's latest lists and CA files.
        #[arg(long)]
        from: PathBuf,
        /// Server ids to remove.
        #[arg(long = "server", required = true)]
        servers: Vec<String>,
        /// New directory for the next lists and the report.
        #[arg(long)]
        out: PathBuf,
        /// Finish an earlier removal: `--from` is that run's `--out`, whose
        /// lists already leave the servers out. Nothing is signed; the lists
        /// are delivered again and the servers wiped once all took them.
        #[arg(long)]
        resume: bool,
    },
    /// Add servers to an installed group: the named hosts are prepared, the
    /// next revision of both lists, signed here, goes to every host.
    Add {
        #[arg(long)]
        group: String,
        /// Every host of the group, the new ones included.
        #[arg(long)]
        hosts: PathBuf,
        /// Directory with the owner's latest lists and CA files.
        #[arg(long)]
        from: PathBuf,
        /// Server ids to add.
        #[arg(long = "server", required = true)]
        servers: Vec<String>,
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        /// New directory for the next lists and the report.
        #[arg(long)]
        out: PathBuf,
    },
    /// Write the signed lists (and invitations) of the latest revision that
    /// never reached an `--out` into a new directory; finish the run from it.
    Recover {
        #[arg(long)]
        group: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Wipe every host of the group. Needs the group id typed again.
    RemoveGroup {
        #[arg(long)]
        hosts: PathBuf,
        #[arg(long)]
        confirm_group: String,
        #[arg(long)]
        group: String,
        /// Only these server ids (default: every host in the file).
        #[arg(long = "only")]
        only: Vec<String>,
    },
}

fn fail(what: impl std::fmt::Display) -> GroupError {
    GroupError(what.to_string())
}

pub fn run(args: GroupArgs) -> Result<(), GroupError> {
    let store =
        PrivateFileStore::new(&args.directory).map_err(|e| fail(format!("directory: {e}")))?;
    match args.command {
        Command::CenterInit {
            backup,
            password_file,
        } => {
            let password = read_password(&password_file)?;
            let draft = CenterDraft::generate(GroupPolicy::default()).map_err(fail)?;
            let proof = draft.write_backup(&backup, &password).map_err(fail)?;
            let center = draft.commit(&store, proof).map_err(fail)?;
            println!("{}", center.group_id().as_str());
            Ok(())
        }
        Command::Install {
            group,
            hosts,
            package,
            pubkey,
            slots,
            out,
        } => {
            let mut issued = Issued::lock(&args.directory, &group)?;
            issued.check_saved(&group)?;
            if issued.latest() != (0, 0) {
                return Err(fail(
                    "lists of this group were signed before; add servers with `group add`",
                ));
            }
            let group = GroupId::parse(&group).map_err(|e| fail(format!("group: {e}")))?;
            let center =
                OwnerCenter::open(&store, &group).map_err(|e| fail(format!("owner key: {e}")))?;
            let hosts_path = hosts;
            let hosts: HostsFile = serde_json::from_slice(&read(&hosts_path)?)
                .map_err(|e| fail(format!("hosts file: {e}")))?;
            let key = read_key(&pubkey)?;
            let server = verified_server(&read(&package)?, &key)?;
            std::fs::create_dir(&out).map_err(|e| fail(format!("out: {e}")))?;
            let request = GroupRequest {
                center: &center,
                hosts: hosts.servers,
                server,
                slots,
                lang: Lang::En,
            };
            // Revision 1 is reserved together with its plan (lists, CA files,
            // invitations), and `--out` holds them, before any host receives
            // them. A failed save leaves the plan for `group recover`.
            let persist = |plan: &aegis_core::group_devices::InstallPlan| {
                let mut files = ListFiles::of(plan).out_files();
                for invitation in &plan.invitations {
                    let bytes = serde_json::to_vec_pretty(invitation).map_err(fail)?;
                    files.push((format!("invitation-{}.json", invitation.device_id), bytes));
                }
                issued.reserve(1, 1, &files)?;
                aegis_provision::group_issued::write_files(&out, &files)?;
                issued.saved()
            };
            let report = runtime()?.block_on(install_group(&request, &out, persist))?;
            let pending: Vec<&str> = report
                .hosts
                .iter()
                .filter(|host| host.state == HostState::InstalledWithoutLists)
                .map(|host| host.server_id.as_str())
                .collect();
            let retry = (!pending.is_empty()).then(|| {
                aegis_provision::group_issued::retry_distribute_hint(
                    &args.directory,
                    group.as_str(),
                    &hosts_path,
                    &out,
                    &pending,
                    issued.pending(),
                )
            });
            let summary = serde_json::json!({
                "hosts": report.hosts,
                "retry_distribute": retry,
            });
            write_new(&out.join("report.json"), summary.to_string().as_bytes())?;
            println!("{summary}");
            if report
                .hosts
                .iter()
                .all(|host| host.state == HostState::Installed)
            {
                Ok(())
            } else {
                Err(fail(
                    "not every server was installed with its lists; see report.json",
                ))
            }
        }
        Command::Update {
            group,
            hosts,
            package,
            pubkey,
            only,
            allow_downgrade,
        } => {
            let _lock = Issued::lock(&args.directory, &group)?;
            let center = open_center(&store, &group)?;
            let hosts = selected(read_hosts(&hosts)?, &only);
            let server = verified_server(&read(&package)?, &read_key(&pubkey)?)?;
            let changes = runtime()?.block_on(update_group(
                &hosts,
                &server,
                center.group_id().as_str(),
                allow_downgrade,
                Lang::En,
            ));
            finish(&changes, hosts.len(), &["updated"])
        }
        Command::Remove {
            group,
            hosts,
            from,
            servers,
            out,
            resume,
        } => {
            let mut issued = Issued::lock(&args.directory, &group)?;
            issued.check_saved(&group)?;
            let center = open_center(&store, &group)?;
            let hosts = read_hosts(&hosts)?;
            let saved = ListFiles::load(&from)?;
            every_member_listed(&saved.server_list, &hosts)?;
            // A resumed removal finishes the latest signed lists, nothing older.
            let resumed = if resume {
                let listed = listed_ids(&saved.server_list)?;
                if servers.iter().any(|id| listed.contains(id)) {
                    return Err(fail(
                        "--resume needs the --out of the removal: its lists must leave the servers out",
                    ));
                }
                let owner = center.public().map_err(|_| fail("owner record"))?;
                let expect = saved.expect(&owner)?;
                issued.check_resume(&group, (expect.server_list, expect.device_list))?;
                Some(expect)
            } else {
                None
            };
            std::fs::create_dir(&out).map_err(|e| fail(format!("out: {e}")))?;
            // The next lists are signed, their revision reserved with them and
            // the lists saved before any host is touched.
            let (next, expect) = if let Some(expect) = resumed {
                (saved, expect)
            } else {
                let (next, expect) = plan_removal(&center, &saved, &servers, unix_now()?)?;
                issued.reserve(expect.server_list, expect.device_list, &next.out_files())?;
                (next, expect)
            };
            next.save(&out)?;
            if !resume {
                issued.saved()?;
            }
            let changes = runtime()?.block_on(deliver_removal(
                &hosts,
                &next,
                expect,
                &servers,
                center.group_id().as_str(),
                Lang::En,
            ));
            write_new(
                &out.join("report.json"),
                serde_json::json!({ "hosts": changes })
                    .to_string()
                    .as_bytes(),
            )?;
            finish(&changes, hosts.len(), &["received_lists", "removed"])
        }
        Command::Add {
            group,
            hosts,
            from,
            servers,
            package,
            pubkey,
            out,
        } => {
            let mut issued = Issued::lock(&args.directory, &group)?;
            issued.check_saved(&group)?;
            let center = open_center(&store, &group)?;
            let hosts = read_hosts(&hosts)?;
            let saved = ListFiles::load(&from)?;
            every_member_listed(&saved.server_list, &hosts)?;
            let server = verified_server(&read(&package)?, &read_key(&pubkey)?)?;
            std::fs::create_dir(&out).map_err(|e| fail(format!("out: {e}")))?;
            let request = AddRequest {
                center: &center,
                saved: &saved,
                ids: &servers,
                server: &server,
                now: unix_now()?,
                out: &out,
                lang: Lang::En,
            };
            // Reserved and saved before any host receives the new lists.
            let persist = |next: &ListFiles, expect: aegis_provision::group_install::Expect| {
                issued.reserve(expect.server_list, expect.device_list, &next.out_files())?;
                next.save(&out)?;
                issued.saved()
            };
            let (_, changes) = runtime()?.block_on(add_to_group(&request, &hosts, persist))?;
            write_new(
                &out.join("report.json"),
                serde_json::json!({ "hosts": changes })
                    .to_string()
                    .as_bytes(),
            )?;
            finish(&changes, hosts.len(), &["installed", "received_lists"])
        }
        Command::RemoveGroup {
            hosts,
            confirm_group,
            group,
            only,
        } => {
            if confirm_group != group {
                return Err(fail("--confirm-group must repeat --group"));
            }
            let _lock = Issued::lock(&args.directory, &group)?;
            let center = open_center(&store, &group)?;
            let hosts = selected(read_hosts(&hosts)?, &only);
            let changes =
                runtime()?.block_on(remove_group(&hosts, center.group_id().as_str(), Lang::En));
            finish(&changes, hosts.len(), &["removed"])
        }
        Command::Recover { group, out } => {
            let mut issued = Issued::lock(&args.directory, &group)?;
            for name in issued.recover(&out)? {
                println!("{}", out.join(name).display());
            }
            Ok(())
        }
        Command::Distribute {
            group,
            hosts,
            from,
            only,
        } => {
            let _lock = Issued::lock(&args.directory, &group)?;
            let center = open_center(&store, &group)?;
            let hosts: HostsFile = serde_json::from_slice(&read(&hosts)?)
                .map_err(|e| fail(format!("hosts file: {e}")))?;
            let files = ListFiles::load(&from)?;
            let owner = center.public().map_err(|_| fail("owner record"))?;
            let expect = files.expect(&owner)?;
            let runtime = runtime()?;
            let mut failed = 0;
            for spec in hosts
                .servers
                .iter()
                .filter(|spec| only.is_empty() || only.contains(&spec.server_id))
            {
                let group = center.group_id().as_str();
                match runtime.block_on(distribute(spec, &files, group, expect, Lang::En)) {
                    Ok(held) => println!("{}: took both lists ({held})", spec.server_id),
                    Err(error) => {
                        eprintln!("{error}");
                        failed += 1;
                    }
                }
            }
            if failed == 0 {
                Ok(())
            } else {
                Err(fail(format!("{failed} host(s) did not receive the lists")))
            }
        }
    }
}

fn open_center(store: &PrivateFileStore, group: &str) -> Result<OwnerCenter, GroupError> {
    let group = GroupId::parse(group).map_err(|e| fail(format!("group: {e}")))?;
    OwnerCenter::open(store, &group).map_err(|e| fail(format!("owner key: {e}")))
}

/// Before anything is signed: every member of the group must be in the hosts
/// file, or the new lists could not be confirmed on it.
fn every_member_listed(server_list: &[u8], hosts: &[HostSpec]) -> Result<(), GroupError> {
    let missing = missing_members(server_list, hosts)?;
    if missing.is_empty() {
        Ok(())
    } else {
        Err(fail(format!(
            "the hosts file must list every server of the group; missing: {}",
            missing.join(", ")
        )))
    }
}

fn read_hosts(path: &Path) -> Result<Vec<HostSpec>, GroupError> {
    let file: HostsFile =
        serde_json::from_slice(&read(path)?).map_err(|e| fail(format!("hosts file: {e}")))?;
    Ok(file.servers)
}

fn selected(hosts: Vec<HostSpec>, only: &[String]) -> Vec<HostSpec> {
    hosts
        .into_iter()
        .filter(|spec| only.is_empty() || only.contains(&spec.server_id))
        .collect()
}

fn runtime() -> Result<tokio::runtime::Runtime, GroupError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| fail("runtime"))
}

fn unix_now() -> Result<u64, GroupError> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| fail("clock"))?
        .as_secs())
}

/// Prints the changes; success only when every host reached a good state.
fn finish(changes: &[HostChange], hosts: usize, good: &[&str]) -> Result<(), GroupError> {
    println!("{}", serde_json::json!({ "hosts": changes }));
    if changes.len() == hosts && changes.iter().all(|c| good.contains(&c.state)) {
        Ok(())
    } else {
        Err(fail("not every host reached the expected state"))
    }
}

fn read(path: &Path) -> Result<Vec<u8>, GroupError> {
    std::fs::read(path).map_err(|e| fail(format!("{}: {e}", path.display())))
}

fn read_password(path: &Path) -> Result<BackupPassword, GroupError> {
    let text = String::from_utf8(read(path)?).map_err(|_| fail("password file is not UTF-8"))?;
    BackupPassword::new(text.trim_end_matches(['\r', '\n']).to_owned()).map_err(fail)
}

fn read_key(path: &Path) -> Result<[u8; 32], GroupError> {
    let bytes = read(path)?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        hex::decode(String::from_utf8_lossy(&bytes).trim()).map_err(|_| fail("pubkey"))?
    };
    decoded.try_into().map_err(|_| fail("pubkey"))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), GroupError> {
    aegis_core::secret_file::write_private_new(path, bytes)
        .map_err(|e| fail(format!("{}: {e}", path.display())))
}
