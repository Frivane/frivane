use super::{
    baseline::Baseline,
    fault::Fault,
    fsops::Dir,
    journal::{Original, Role},
    HostFacts,
};
use crate::{command, database::DatabaseLease, Error, Result};
use std::{collections::BTreeMap, path::Path, process::Command, time::Duration};

pub(crate) struct Roots {
    pub boot: Dir,
    pub entries: Dir,
    pub conf: Dir,
    pub grub: Dir,
}
impl Roots {
    pub fn open() -> Result<Self> {
        Ok(Self {
            boot: Dir::open(Path::new("/boot"))?,
            entries: Dir::open(Path::new("/boot/loader/entries"))?,
            conf: Dir::open(Path::new("/etc/dracut.conf.d"))?,
            grub: Dir::open(Path::new("/boot/grub2"))?,
        })
    }
    pub fn role(&self, role: Role) -> &Dir {
        match role {
            Role::Image => &self.boot,
            Role::DropIn => &self.conf,
            Role::Bls => &self.entries,
        }
    }
}

fn fields(text: &str) -> Result<BTreeMap<&str, &str>> {
    let mut map = BTreeMap::new();
    if text.len() > 16384 || text.contains('\0') {
        return Err(Error::Boot);
    }
    for row in text
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (k, v) = row.split_once(' ').ok_or(Error::Boot)?;
        if ![
            "title",
            "version",
            "linux",
            "initrd",
            "options",
            "grub_users",
            "grub_arg",
            "grub_class",
        ]
        .contains(&k)
            || map.insert(k, v.trim()).is_some()
        {
            return Err(Error::Boot);
        }
    }
    Ok(map)
}

pub(crate) fn environment(roots: &Roots) -> Result<BTreeMap<String, String>> {
    let (b, _) = roots.grub.read("grubenv", 1024)?;
    if b.len() != 1024 || !b.starts_with(b"# GRUB Environment Block\n") {
        return Err(Error::Boot);
    }
    let text = std::str::from_utf8(&b).map_err(|_| Error::Boot)?;
    let mut out = BTreeMap::new();
    for line in text
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (k, v) = line.split_once('=').ok_or(Error::Boot)?;
        if ![
            "saved_entry",
            "next_entry",
            "menu_auto_hide",
            "boot_success",
            "boot_indeterminate",
            "recordfail",
            "prev_saved_entry",
            "tuned_params",
            "tuned_initrd",
        ]
        .contains(&k)
            || out.insert(k.into(), v.into()).is_some()
        {
            return Err(Error::Boot);
        }
        if matches!(k, "tuned_params" | "tuned_initrd") && !v.is_empty() {
            return Err(Error::Boot);
        }
    }
    Ok(out)
}

fn normal_tokens(cmdline: &str) -> Vec<&str> {
    let mut words: Vec<_> = cmdline
        .split_whitespace()
        .filter(|s| !s.starts_with("BOOT_IMAGE="))
        .collect();
    words.sort_unstable();
    words
}

pub(crate) fn original(
    roots: &Roots,
    base: &Baseline,
    lease: &DatabaseLease,
    host: &HostFacts,
) -> Result<(Original, Vec<u8>, Vec<u8>)> {
    if host
        .cmdline
        .split_whitespace()
        .any(|s| s.starts_with("aegis.nonce="))
    {
        return Err(Error::OrdinaryBootRequired);
    }
    let candidates: Vec<_> = std::fs::read_dir(roots.entries.path())?
        .map(|p| p.map(|p| p.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|p| p.to_str().is_some_and(|s| s.ends_with(".conf")))
        .collect();
    if candidates.len() != 1 {
        return Err(Error::Boot);
    }
    let name = candidates[0].to_str().ok_or(Error::Boot)?;
    let (bytes, bls) = roots.entries.read(name, 16384)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Format)?;
    let map = fields(text)?;
    let image = format!("initramfs-{}.img", host.kernel);
    let linux = format!("/vmlinuz-{}", host.kernel);
    if map.get("version") != Some(&host.kernel.as_str())
        || map.get("linux") != Some(&linux.as_str())
    {
        return Err(Error::Boot);
    }
    let initrd = *map.get("initrd").ok_or(Error::Boot)?;
    if initrd != format!("/{image}") && initrd != format!("/{image} $tuned_initrd") {
        return Err(Error::Boot);
    }
    let options = *map.get("options").ok_or(Error::Boot)?;
    super::local_cmdline(options)?;
    if normal_tokens(options) != normal_tokens(&host.cmdline) {
        return Err(Error::Boot);
    }
    let env = environment(roots)?;
    let saved_entry = name.strip_suffix(".conf").ok_or(Error::Boot)?.to_string();
    if env.get("saved_entry") != Some(&saved_entry)
        || env.get("next_entry").is_some_and(|s| !s.is_empty())
    {
        return Err(Error::Boot);
    }
    let (initrd_bytes, initrd) = roots.boot.read(&image, 128 << 20)?;
    let kernel = roots
        .boot
        .read(&format!("vmlinuz-{}", host.kernel), 128 << 20)?
        .0;
    base.kernel(lease, &host.kernel, &kernel)?;
    let o = Original {
        kernel: host.kernel.clone(),
        initrd,
        bls_name: name.into(),
        bls,
        saved_entry,
        boot_id: host.boot_id.clone(),
    };
    Ok((o, initrd_bytes, bytes))
}

pub(crate) fn check_original(
    roots: &Roots,
    o: &Original,
    base: &Baseline,
    lease: &DatabaseLease,
) -> Result<()> {
    roots
        .boot
        .matches(&format!("initramfs-{}.img", o.kernel), &o.initrd)?;
    roots.entries.matches(&o.bls_name, &o.bls)?;
    if environment(roots)?.get("saved_entry") != Some(&o.saved_entry) {
        return Err(Error::Changed);
    }
    let kernel = roots
        .boot
        .read(&format!("vmlinuz-{}", o.kernel), 128 << 20)?
        .0;
    base.kernel(lease, &o.kernel, &kernel)
}

pub(crate) fn candidate(o: &Original, original: &[u8], nonce: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(original).map_err(|_| Error::Format)?;
    let f = fields(text)?;
    let options = *f.get("options").ok_or(Error::Boot)?;
    if options.split_whitespace().any(|s| {
        s.starts_with("rd.shell") || s.starts_with("rd.emergency") || s.starts_with("aegis.nonce")
    }) {
        return Err(Error::Boot);
    }
    let options = format!("{options} rd.shell=0 rd.emergency=reboot aegis.nonce={nonce}");
    super::local_cmdline(&options)?;
    Ok(format!("title AEGIS AlmaLinux one-shot {}\nversion {}\nlinux /vmlinuz-{}\ninitrd /{}\noptions {options}\ngrub_users $grub_users\ngrub_arg --unrestricted\ngrub_class almalinux\n",&nonce[..12],o.kernel,o.kernel,Role::Image.target(nonce)).into_bytes())
}

pub(crate) fn select(
    roots: &Roots,
    o: &Original,
    nonce: &str,
    set: bool,
    fault: &mut Fault,
) -> Result<()> {
    let env = environment(roots)?;
    if env.get("saved_entry") != Some(&o.saved_entry) {
        return Err(Error::Changed);
    }
    let wanted = format!("aegis-alma-{nonce}");
    if env
        .get("next_entry")
        .is_some_and(|s| !s.is_empty() && s != &wanted)
    {
        return Err(Error::Changed);
    }
    let mut cmd = Command::new("/usr/bin/grub2-editenv");
    cmd.arg("/boot/grub2/grubenv");
    if set {
        cmd.args(["set", &format!("next_entry={wanted}")]);
    } else {
        cmd.args(["unset", "next_entry"]);
    }
    command::run(&mut cmd, 4096, Duration::from_secs(15))?;
    fault.after("grub_next_entry_update");
    roots.grub.sync(fault)?;
    let env = environment(roots)?;
    if env.get("saved_entry") != Some(&o.saved_entry)
        || if set {
            env.get("next_entry") != Some(&wanted)
        } else {
            env.get("next_entry").is_some_and(|s| !s.is_empty())
        }
    {
        return Err(Error::Changed);
    }
    Ok(())
}

pub(crate) fn grubby(o: &Original, nonce: &str) -> Result<()> {
    let b = command::run(
        Command::new("/usr/libexec/grubby/grubby-bls")
            .arg(format!("--info=/boot/vmlinuz-{}", o.kernel)),
        65536,
        Duration::from_secs(15),
    )?;
    let text = std::str::from_utf8(&b).map_err(|_| Error::Boot)?;
    let mut matched = false;
    let wanted = format!("id=\"aegis-alma-{nonce}\"");
    for block in text.split("index=").skip(1) {
        if block.lines().any(|s| s == wanted) {
            if matched
                || !block
                    .lines()
                    .any(|s| s == format!("initrd=\"/boot/{}\"", Role::Image.target(nonce)))
            {
                return Err(Error::Boot);
            }
            matched = true;
        }
    }
    if !matched {
        return Err(Error::Boot);
    }
    Ok(())
}
