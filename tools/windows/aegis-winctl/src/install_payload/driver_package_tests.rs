use super::*;

#[derive(Clone, Debug, PartialEq)]
enum Step {
    RemoveNode,
    Add(String),
    Delete(String),
}

/// A driver store in memory. `fail_at` breaks one changing call by its number.
struct Memory {
    packages: Vec<(String, Files)>,
    nodes: Vec<String>,
    steps: Vec<Step>,
    fail_at: Option<usize>,
    /// The broken call changed the store before it reported its failure.
    late: bool,
    silent: bool,
    /// Every package carries the same INF, so Windows keeps the one it has.
    same_inf: bool,
    untrusted: bool,
    next: u32,
}

fn source(label: &str) -> Source {
    Source {
        inf: PathBuf::from(label).join(INF),
        files: NAMES
            .iter()
            .map(|name| (name.to_string(), format!("{label}-{name}")))
            .collect(),
    }
}

impl Memory {
    fn new(packages: &[&Source], nodes: &[&str]) -> Self {
        Self {
            packages: packages
                .iter()
                .enumerate()
                .map(|(index, source)| (format!("oem{index}.inf"), source.files.clone()))
                .collect(),
            nodes: nodes.iter().map(|node| node.to_string()).collect(),
            steps: Vec::new(),
            fail_at: None,
            late: false,
            silent: false,
            same_inf: false,
            untrusted: false,
            next: 10,
        }
    }

    fn files(&self) -> Vec<&Files> {
        self.packages.iter().map(|(_, files)| files).collect()
    }

    fn step(&mut self, step: Step, apply: impl FnOnce(&mut Self)) -> Result<bool, WinctlError> {
        let broken = self.fail_at == Some(self.steps.len());
        self.steps.push(step);
        if !broken || self.late {
            apply(self);
        }
        if broken && !self.silent {
            return Err(refused("synthetic failure".into()));
        }
        Ok(false)
    }
}

impl Store for Memory {
    fn verify(&mut self, _: &Source) -> Result<(), WinctlError> {
        if self.untrusted {
            return Err(refused("untrusted".into()));
        }
        Ok(())
    }
    fn published(&mut self) -> Result<Vec<Published>, WinctlError> {
        Ok(self
            .packages
            .iter()
            .map(|(name, files)| Published {
                name: name.clone(),
                files: files.clone(),
            })
            .collect())
    }
    fn nodes(&mut self) -> Result<Vec<String>, WinctlError> {
        Ok(self.nodes.clone())
    }
    fn remove_node(&mut self, id: &str) -> Result<bool, WinctlError> {
        let id = id.to_owned();
        self.step(Step::RemoveNode, |store| {
            store.nodes.retain(|node| *node != id)
        })
    }
    fn add(&mut self, source: &Source) -> Result<bool, WinctlError> {
        let files = source.files.clone();
        self.step(Step::Add(files[INF].clone()), |store| {
            if store.same_inf && !store.packages.is_empty() {
                return;
            }
            store
                .packages
                .push((format!("oem{}.inf", store.next), files));
            store.next += 1;
        })
    }
    fn delete(&mut self, name: &str) -> Result<bool, WinctlError> {
        let name = name.to_owned();
        self.step(Step::Delete(name.clone()), |store| {
            store.packages.retain(|(other, _)| *other != name)
        })
    }
}

#[test]
fn a_first_installation_adds_the_package_and_a_repeat_changes_nothing() {
    let new = source("new");
    let mut store = Memory::new(&[], &[]);
    assert!(replace(&mut store, None, Some(&new)).unwrap().changed);
    assert_eq!(store.files(), [&new.files]);
    let steps = store.steps.len();
    assert_eq!(
        replace(&mut store, None, Some(&new)).unwrap(),
        Change::default()
    );
    assert_eq!(store.steps.len(), steps);
}

#[test]
fn an_upgrade_removes_the_node_then_adds_the_new_package_then_drops_the_old_one() {
    let (old, new) = (source("old"), source("new"));
    let mut store = Memory::new(&[&old], &["node"]);
    replace(&mut store, Some(&old), Some(&new)).unwrap();
    assert_eq!(
        store.steps,
        [
            Step::RemoveNode,
            Step::Add("new-aegis-tun.inf".into()),
            Step::Delete("oem0.inf".into()),
        ]
    );
    assert_eq!(store.files(), [&new.files]);
    assert!(store.nodes.is_empty());
}

#[test]
fn every_failed_step_restores_the_previous_package() {
    let (old, new) = (source("old"), source("new"));
    for (from, same_inf, steps) in [
        (None, false, 1),
        (Some(&old), false, 3),
        (Some(&old), true, 4),
    ] {
        for fail_at in 0..steps {
            for (late, silent) in [(false, false), (true, false), (false, true)] {
                let before: Vec<&Source> = from.into_iter().collect();
                let nodes: &[&str] = if from.is_some() { &["node"] } else { &[] };
                let mut store = Memory::new(&before, nodes);
                (store.fail_at, store.late, store.silent) = (Some(fail_at), late, silent);
                store.same_inf = same_inf;
                // An add that silently changed nothing is simply repeated.
                if silent && fail_at == 1 {
                    replace(&mut store, from, Some(&new)).unwrap();
                    assert_eq!(store.files(), [&new.files]);
                    continue;
                }
                let error = replace(&mut store, from, Some(&new)).unwrap_err();
                assert!(
                    error.to_string().contains("previous state was restored"),
                    "{error}"
                );
                let expected: Vec<&Files> = from.iter().map(|old| &old.files).collect();
                assert_eq!(store.files(), expected, "{fail_at} {late} {silent}");
            }
        }
    }
}

#[test]
fn a_package_windows_refuses_leaves_the_old_one_untouched() {
    let (old, new) = (source("old"), source("new"));
    let mut store = Memory::new(&[&old], &["node"]);
    store.fail_at = Some(1);
    assert!(replace(&mut store, Some(&old), Some(&new)).is_err());
    assert_eq!(store.packages, [("oem0.inf".to_string(), old.files)]);
    assert_eq!(store.steps.len(), 2, "{:?}", store.steps);
}

#[test]
fn an_untrusted_package_stops_before_any_change() {
    let (old, new) = (source("old"), source("new"));
    let mut store = Memory::new(&[&old], &["node"]);
    store.untrusted = true;
    assert!(preflight(&mut store, Some(&old), Some(&new)).is_err());
    assert!(replace(&mut store, Some(&old), Some(&new)).is_err());
    assert!(store.steps.is_empty() && store.nodes.len() == 1);
    // The package that already serves is never judged again.
    assert!(preflight(&mut store, Some(&old), Some(&old)).is_ok());
}

#[test]
fn a_package_with_the_same_inf_replaces_the_old_one() {
    let (old, new) = (source("old"), source("new"));
    let mut store = Memory::new(&[&old], &["node"]);
    store.same_inf = true;
    replace(&mut store, Some(&old), Some(&new)).unwrap();
    assert_eq!(store.files(), [&new.files]);
    let add = || Step::Add("new-aegis-tun.inf".into());
    let delete = Step::Delete("oem0.inf".into());
    assert_eq!(store.steps, [Step::RemoveNode, add(), delete, add()]);
}

#[test]
fn a_failed_restore_is_reported_beside_the_first_failure() {
    struct Stuck(Memory);
    impl Store for Stuck {
        fn verify(&mut self, _: &Source) -> Result<(), WinctlError> {
            Ok(())
        }
        fn published(&mut self) -> Result<Vec<Published>, WinctlError> {
            self.0.published()
        }
        fn nodes(&mut self) -> Result<Vec<String>, WinctlError> {
            self.0.nodes()
        }
        fn remove_node(&mut self, id: &str) -> Result<bool, WinctlError> {
            self.0.remove_node(id)
        }
        fn add(&mut self, source: &Source) -> Result<bool, WinctlError> {
            self.0.add(source)
        }
        fn delete(&mut self, _: &str) -> Result<bool, WinctlError> {
            Err(refused("delete refused".into()))
        }
    }
    let (old, new) = (source("old"), source("new"));
    let mut store = Stuck(Memory::new(&[&old], &["node"]));
    let error = replace(&mut store, Some(&old), Some(&new))
        .unwrap_err()
        .to_string();
    assert!(error.contains("restoring the previous state failed"));
    assert_eq!(error.matches("delete refused").count(), 2, "{error}");
}

#[test]
fn a_package_installed_by_hand_is_never_replaced_or_removed() {
    let (old, new, foreign) = (source("old"), source("new"), source("foreign"));
    let mut store = Memory::new(&[&foreign], &["node"]);
    let error = replace(&mut store, None, Some(&new)).unwrap_err();
    assert!(error.to_string().contains("oem0.inf"), "{error}");
    assert!(replace(&mut store, Some(&old), None).is_err());
    assert_eq!(remove(&mut store, &old).unwrap(), Change::default());
    assert!(store.steps.is_empty());
    assert_eq!(store.files(), [&foreign.files]);
}

#[test]
fn removal_takes_the_node_first_and_keeps_the_package_when_the_node_stays() {
    let own = source("own");
    let mut store = Memory::new(&[&own], &["node", "second"]);
    store.fail_at = Some(1);
    assert!(remove(&mut store, &own).is_err());
    assert_eq!(store.files(), [&own.files], "package must stay usable");
    store.fail_at = None;
    assert!(remove(&mut store, &own).unwrap().changed);
    assert!(store.packages.is_empty() && store.nodes.is_empty());
    assert_eq!(store.steps.last(), Some(&Step::Delete("oem0.inf".into())));
    assert_eq!(remove(&mut store, &own).unwrap(), Change::default());
}

#[test]
fn a_package_that_windows_silently_keeps_is_an_error() {
    let own = source("own");
    let mut store = Memory::new(&[&own], &[]);
    (store.fail_at, store.silent) = (Some(0), true);
    let error = remove(&mut store, &own).unwrap_err();
    assert!(error.to_string().contains("restart"), "{error}");
}
