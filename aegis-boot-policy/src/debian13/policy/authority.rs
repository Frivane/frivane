//! Only the existing dispatcher transaction or its admitted SCM_RIGHTS lease.
use super::{io, need, Result};
use crate::{
    actors::{Observer, Systemd},
    files::{identity, Root},
    lease::LOCKS,
};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

pub(super) struct Authority {
    files: Vec<Option<File>>,
    token: Option<String>,
}

pub(super) trait Check {
    fn check(&self, root: &Root) -> Result<()>;
}

impl Authority {
    pub(super) fn acquire(
        root: &Root,
        transaction: Option<i32>,
        held: &[i32],
        token: Option<&str>,
    ) -> Result<Self> {
        let guarded = !io(root.absent(crate::state::GUARD), "policy_authority")?;
        need(
            if guarded {
                transaction.is_none() && held.len() == 4 && token.is_some()
            } else {
                transaction.is_some() && held.is_empty() && token.is_none()
            },
            "policy_authority",
        )?;
        let descriptors = if guarded {
            held.to_vec()
        } else {
            vec![transaction.unwrap_or(-1)]
        };
        need(
            descriptors.iter().all(|fd| *fd >= 3)
                && descriptors
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == descriptors.len(),
            "policy_authority",
        )?;
        for fd in &descriptors {
            let flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
            need(
                flags >= 0
                    && unsafe { libc::fcntl(*fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
                "policy_authority",
            )?;
        }
        // pass_fds creates child-owned copies. Take them so Drop closes guard last.
        let files = descriptors
            .into_iter()
            .map(|fd| Some(unsafe { File::from_raw_fd(fd) }))
            .collect();
        let result = Self {
            files,
            token: token.map(str::to_owned),
        };
        if !guarded {
            quiet(root)?;
        }
        result.check(root)?;
        Ok(result)
    }
}

impl Check for Authority {
    fn check(&self, root: &Root) -> Result<()> {
        if let Some(token) = &self.token {
            let raw: [RawFd; 4] = self
                .files
                .iter()
                .map(|file| file.as_ref().unwrap().as_raw_fd())
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| super::error("policy_authority"))?;
            return io(
                crate::runtime::delegated_inverse(raw, token),
                "policy_removal_admission",
            );
        }
        need(
            io(root.absent(crate::state::GUARD), "policy_authority")?,
            "policy_guard_requires_admission",
        )?;
        let file = self.files[0].as_ref().unwrap();
        let named = io(root.open(LOCKS[2]), "policy_transaction_lock")?;
        io(
            root.trusted(&io(file.metadata(), "policy_transaction_lock")?, false),
            "policy_transaction_lock",
        )?;
        need(
            identity(&io(file.metadata(), "policy_transaction_lock")?)
                == identity(&io(named.metadata(), "policy_transaction_lock")?),
            "policy_transaction_lock",
        )?;
        io(crate::inherited::exclusive(file), "policy_transaction_lock")?;
        need(
            unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK),
            "policy_transaction_lock",
        )?;
        Ok(())
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        if self.token.is_some() {
            for index in [3, 2, 0, 1] {
                drop(self.files[index].take());
            }
        }
    }
}

pub(super) fn quiet(root: &Root) -> Result<()> {
    for path in [
        crate::state::GUARD,
        "/var/lib/aegis-auto/control",
        "/var/lib/aegis-install/client/auto-guardian-install.json",
    ] {
        need(io(root.absent(path), "policy_actors")?, "policy_actors")?;
    }
    let mut observer = Systemd::new();
    io(crate::actors::observe(&mut observer), "policy_actors")?;
    for unit in [
        "aegis-client.service",
        "aegis-auto-guardian.service",
        "aegis-auto-guardian-watchdog.service",
        "aegis-device-egress-guard.service",
        "aegis-foreign-policy-monitor.service",
        "aegis-auto-capture-topology.service",
        "aegis-device-dhcp-refresh.service",
    ] {
        let raw = io(
            observer.run(&[
                "show",
                unit,
                "-p",
                "ActiveState",
                "-p",
                "MainPID",
                "-p",
                "ControlPID",
            ]),
            "policy_actors",
        )?;
        let mut rows = std::collections::BTreeMap::new();
        for line in raw.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| super::error("policy_actors"))?;
            need(rows.insert(key, value).is_none(), "policy_actors")?;
        }
        need(
            rows.len() == 3
                && matches!(rows.get("ActiveState"), Some(&"inactive" | &"failed"))
                && rows.get("MainPID") == Some(&"0")
                && rows.get("ControlPID") == Some(&"0"),
            "policy_actors",
        )?;
    }
    Ok(())
}
