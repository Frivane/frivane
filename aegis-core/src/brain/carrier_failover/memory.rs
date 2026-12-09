//! Сериализация ограниченной памяти сетей.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

impl CarrierFailover {
    /// Bounded per-network memory. The blob stores carrier indexes, cooldown
    /// and the salted network key. It has no address, name or route string.
    /// Networks older than the import age bound are left out, and when the
    /// rest would exceed [`MAX_MEMORY_BYTES`] the least recently used
    /// networks are left out first, so a written file is always one the
    /// import accepts. A reserved recovery trial belongs to this process and
    /// is never written. A file that does not match this pool is refused
    /// whole on import; nothing there is trimmed.
    pub fn export_memory(&self, now: Instant) -> Result<Vec<u8>, String> {
        self.export_memory_at(now, SystemTime::now())
    }

    /// Явные монотонные и календарные часы для сохранения и проверки срока.
    pub fn export_memory_at(&self, now: Instant, wall: SystemTime) -> Result<Vec<u8>, String> {
        let saved_at_unix_ms = unix_ms(wall)?;
        let carriers = u8::try_from(self.carriers).map_err(|_| "carrier count does not fit")?;
        let mut recent: Vec<&NetworkState> = self.networks.iter().collect();
        recent.sort_by_key(|network| network.age(now));
        let mut networks = Vec::with_capacity(recent.len());
        for network in recent {
            let age_ms = u64::try_from(network.age(now).as_millis()).unwrap_or(u64::MAX);
            if age_ms > MAX_MEMORY_AGE_MS || network.key == NetworkKey::UNKNOWN {
                continue;
            }
            let mut breakers = Vec::with_capacity(network.breakers.len());
            for breaker in &network.breakers {
                let cooldown_remaining_ms = match breaker.open_until {
                    Some(until) => Some(
                        u64::try_from(until.saturating_duration_since(now).as_millis())
                            .map_err(|_| "carrier memory cooldown does not fit".to_owned())?,
                    ),
                    None => None,
                };
                breakers.push(PersistedBreaker {
                    level: breaker.level,
                    degraded: breaker.degraded,
                    cooldown_remaining_ms,
                    trial: false,
                    last_signal: breaker.last_signal,
                });
            }
            networks.push(PersistedNetwork {
                key: *network.key.as_bytes(),
                quic_v2: if network.quic_v2.iter().all(quic_v2::State::is_empty) {
                    Vec::new()
                } else {
                    network
                        .quic_v2
                        .iter()
                        .map(|state| state.save(now))
                        .collect()
                },
                breakers,
                active: match network.active {
                    Some(index) => {
                        Some(u8::try_from(index).map_err(|_| "carrier index does not fit")?)
                    }
                    None => None,
                },
                age_ms,
            });
        }
        for kept in (0..=networks.len()).rev() {
            let bytes = serde_json::to_vec(&CarrierMemoryView {
                schema: MEMORY_SCHEMA,
                saved_at_unix_ms,
                carriers,
                networks: &networks[..kept],
            })
            .map_err(|_| "carrier memory encode failed".to_owned())?;
            if bytes.len() <= MAX_MEMORY_BYTES {
                return Ok(bytes);
            }
        }
        Err("carrier memory exceeds the bound".into())
    }

    /// Replace this controller's network memory from `export_memory` bytes.
    /// On any mismatch the previous memory stays as it was.
    pub fn import_memory(&mut self, bytes: &[u8], now: Instant) -> Result<(), String> {
        self.import_memory_at(bytes, now, SystemTime::now())
    }

    /// Время выключенного клиента расходует срок записи и cooldown.
    /// Старый формат без календарной отметки намеренно не принимается.
    pub fn import_memory_at(
        &mut self,
        bytes: &[u8],
        now: Instant,
        wall: SystemTime,
    ) -> Result<(), String> {
        let result = self.import_memory_checked(bytes, now, wall);
        let (decision, reason) = if result.is_ok() {
            (
                aegis_explain::Decision::Loaded,
                aegis_explain::Reason::MemoryValid,
            )
        } else {
            (
                aegis_explain::Decision::Rejected,
                aegis_explain::Reason::MemoryRefused,
            )
        };
        aegis_explain::emit(
            aegis_explain::Module::Memory,
            decision,
            reason,
            aegis_explain::Metrics {
                count: self.networks.len(),
                ..aegis_explain::Metrics::default()
            },
        );
        result
    }

    fn import_memory_checked(
        &mut self,
        bytes: &[u8],
        now: Instant,
        wall: SystemTime,
    ) -> Result<(), String> {
        if bytes.len() > MAX_MEMORY_BYTES {
            return Err("carrier memory exceeds the bound".into());
        }
        let file: CarrierMemoryFile =
            serde_json::from_slice(bytes).map_err(|_| "carrier memory refused".to_owned())?;
        if file.schema != MEMORY_SCHEMA || file.saved_at_unix_ms == 0 {
            return Err("carrier memory schema refused".into());
        }
        if usize::from(file.carriers) != self.carriers {
            return Err("carrier memory does not match the pool".into());
        }
        if file.networks.len() > usize::from(self.settings.max_networks) {
            return Err("carrier memory exceeds the network bound".into());
        }
        let elapsed_ms = unix_ms(wall)?
            .checked_sub(file.saved_at_unix_ms)
            .ok_or_else(|| "carrier memory future timestamp refused".to_owned())?;
        let mut seen = Vec::with_capacity(file.networks.len());
        let mut networks = Vec::with_capacity(file.networks.len());
        for network in file.networks {
            if seen.contains(&network.key) {
                return Err("carrier memory has a duplicate network".into());
            }
            seen.push(network.key);
            if let Some(network) =
                network.restore(self.carriers, &self.settings, now, elapsed_ms)?
            {
                networks.push(network);
            }
        }
        self.networks = networks;
        Ok(())
    }
}

/// The written form of [`CarrierMemoryFile`] over a borrowed prefix of the
/// networks (most recently used first).
#[derive(Serialize)]
struct CarrierMemoryView<'a> {
    schema: u8,
    saved_at_unix_ms: u64,
    carriers: u8,
    networks: &'a [PersistedNetwork],
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CarrierMemoryFile {
    schema: u8,
    saved_at_unix_ms: u64,
    carriers: u8,
    networks: Vec<PersistedNetwork>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedNetwork {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    quic_v2: Vec<quic_v2::Saved>,
    key: [u8; 16],
    breakers: Vec<PersistedBreaker>,
    active: Option<u8>,
    age_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedBreaker {
    level: u8,
    degraded: u8,
    cooldown_remaining_ms: Option<u64>,
    trial: bool,
    last_signal: Option<CarrierSignal>,
}

fn unix_ms(wall: SystemTime) -> Result<u64, String> {
    wall.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| "carrier memory clock refused".to_owned())
}

impl PersistedNetwork {
    fn restore(
        self,
        carriers: usize,
        settings: &CarrierFailoverSettings,
        now: Instant,
        elapsed_ms: u64,
    ) -> Result<Option<NetworkState>, String> {
        if self.breakers.len() != carriers || self.age_ms > MAX_MEMORY_AGE_MS {
            return Err("carrier memory network refused".into());
        }
        let quic_v2 = if self.quic_v2.is_empty() {
            vec![quic_v2::State::default(); carriers]
        } else if self.quic_v2.len() == carriers {
            self.quic_v2
                .into_iter()
                .map(|state| state.restore(settings, now, elapsed_ms))
                .collect::<Result<_, _>>()?
        } else {
            return Err("QUIC version memory pool refused".into());
        };
        let active = match self.active {
            Some(index) if usize::from(index) < carriers => Some(usize::from(index)),
            Some(_) => return Err("carrier memory active index refused".into()),
            None => None,
        };
        let mut breakers = Vec::with_capacity(carriers);
        for breaker in self.breakers {
            if breaker.level > 32
                || breaker.degraded > 8
                || (breaker.trial && breaker.cooldown_remaining_ms.is_none())
            {
                return Err("carrier memory breaker refused".into());
            }
            let open_until = match breaker.cooldown_remaining_ms {
                Some(remaining) if remaining <= settings.max_cooldown_ms => Some(
                    now.checked_add(Duration::from_millis(remaining.saturating_sub(elapsed_ms)))
                        .ok_or_else(|| "carrier memory cooldown refused".to_owned())?,
                ),
                Some(_) => return Err("carrier memory cooldown refused".into()),
                None => None,
            };
            breakers.push(Breaker {
                level: breaker.level,
                degraded: breaker.degraded,
                open_until,
                opened_at: None,
                trial: false,
                last_signal: breaker.last_signal,
            });
        }
        let age_ms = self.age_ms.saturating_add(elapsed_ms);
        if age_ms > MAX_MEMORY_AGE_MS || self.key == *NetworkKey::UNKNOWN.as_bytes() {
            return Ok(None);
        }
        Ok(Some(NetworkState {
            key: NetworkKey::from_bytes(self.key),
            quic_v2,
            breakers,
            active,
            startup_preference: active,
            touched: now,
            imported_age: Duration::from_millis(age_ms),
        }))
    }
}
