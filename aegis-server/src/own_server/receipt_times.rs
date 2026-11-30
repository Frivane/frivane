//! Originally verified receipt timestamps, including durable pre-pruning summaries.
use super::*;
use crate::own_server::inventory::ReceiptTimes;
use std::collections::BTreeMap;

impl Issuer {
    pub(super) fn archive_owner_receipt(&self, stored: &StoredReceipt) -> io::Result<()> {
        // Called only after validate_stored, before deletion and before any new
        // issuance journal. Failure preserves the receipt and creates no barrier.
        let mut history = read_history(&self.config.registry)?;
        if !merge(&mut history, &stored.receipt) {
            return Ok(());
        }
        if history.len() > 4096 {
            return Err(rejected("owner history count exceeded"));
        }
        let path = history_path(&self.config.registry);
        let parent = enrollment::trusted_parent(&path)?;
        let bytes = serialize(&history, 1024 * 1024)?;
        let mut file = tempfile::NamedTempFile::new_in(&parent)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(&path).map_err(|e| e.error)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
    pub(crate) fn owner_receipt_times(&self) -> io::Result<BTreeMap<String, ReceiptTimes>> {
        let mut result = read_history(&self.config.registry)?;
        let entries = match fs::read_dir(&self.receipts) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(result),
            Err(e) => return Err(e),
        };
        let mut total = 0u64;
        for (index, entry) in entries.enumerate() {
            if index >= MAX_RECEIPTS {
                return Err(rejected("receipt count exceeded"));
            }
            let path = entry?.path();
            let stored: StoredReceipt = read_json_optional(&path, MAX_RECEIPT)?
                .ok_or_else(|| rejected("receipt disappeared"))?;
            total = total
                .checked_add(serialize(&stored, MAX_RECEIPT)?.len() as u64)
                .ok_or_else(|| rejected("receipt size overflow"))?;
            if total > self.config.max_receipt_bytes_total {
                return Err(rejected("receipt bytes exceeded"));
            }
            self.validate_stored(&stored)?;
            merge(&mut result, &stored.receipt);
        }
        // A concurrent prune persists its summary before deleting a receipt.
        // Re-read summaries so a directory scan cannot silently lose those dates.
        for (id, archived) in read_history(&self.config.registry)? {
            let row = result.entry(id).or_default();
            if let Some(at) = archived.enrolled {
                row.enrolled = Some(row.enrolled.map_or(at, |old| old.min(at)));
            }
            if let Some(at) = archived.renewed {
                row.renewed = Some(row.renewed.map_or(at, |old| old.max(at)));
            }
        }
        Ok(result)
    }
}

fn history_path(registry: &Path) -> PathBuf {
    let mut path = registry.as_os_str().to_os_string();
    path.push(".owner-history.json");
    path.into()
}

fn read_history(registry: &Path) -> io::Result<BTreeMap<String, ReceiptTimes>> {
    let path = history_path(registry);
    if let Err(error) = fs::symlink_metadata(&path) {
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(BTreeMap::new());
        }
        return Err(error);
    }
    let bytes = aegis_core::secret_file::read_config(&path, 1024 * 1024)?;
    let rows: BTreeMap<String, ReceiptTimes> =
        serde_json::from_slice(&bytes).map_err(|_| rejected("owner history invalid"))?;
    if rows.len() > 4096 {
        return Err(rejected("owner history count exceeded"));
    }
    for (id, times) in &rows {
        registry::validate_device_id(id)?;
        if times.enrolled == Some(0) || times.renewed == Some(0) {
            return Err(rejected("owner history time invalid"));
        }
    }
    Ok(rows)
}

fn merge(rows: &mut BTreeMap<String, ReceiptTimes>, receipt: &EnrollmentReceipt) -> bool {
    let row = rows.entry(receipt.device_id.clone()).or_default();
    let before = (row.enrolled, row.renewed);
    let at = receipt.not_before_unix_secs;
    match receipt.binding.operation {
        Operation::Redeem => row.enrolled = Some(row.enrolled.map_or(at, |old| old.min(at))),
        Operation::Renew => row.renewed = Some(row.renewed.map_or(at, |old| old.max(at))),
    }
    before != (row.enrolled, row.renewed)
}
