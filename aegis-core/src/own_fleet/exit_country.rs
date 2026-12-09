//! Optional operator-declared geography; never permission or IP geolocation.
use super::{Error, Fleet, Manifest, ServerRole};

fn valid(country: &Option<String>) -> bool {
    country
        .as_ref()
        .is_none_or(|value| value.len() == 2 && value.bytes().all(|byte| byte.is_ascii_uppercase()))
}

impl Manifest {
    pub(super) fn validate_exit_countries(&self) -> Result<(), Error> {
        if self.servers.iter().any(|server| {
            !valid(&server.exit_country)
                || (!server.role.is_direct() && server.exit_country.is_some())
        }) || self
            .home_exits
            .iter()
            .any(|exit| !valid(&exit.exit_country))
        {
            return Err(Error::Format);
        }
        Ok(())
    }
}

impl Fleet {
    /// Inspect the admitted final exit. This does not enable chain/home transport.
    /// Legacy profiles carry no owner-signed country. Unknown ids yield None.
    pub fn exit_country(&self, selected_id: &str, now: u64) -> Result<Option<&str>, Error> {
        self.check_time(now)?;
        if self.checkpoint.is_none() {
            return Ok(None);
        }
        if let Some(server) = self.servers.iter().find(|server| server.id == selected_id) {
            let exit = match &server.role {
                ServerRole::Direct => server,
                ServerRole::FirstHop { next_server_id } => self
                    .servers
                    .iter()
                    .find(|candidate| candidate.id == *next_server_id)
                    .ok_or(Error::Format)?,
            };
            return Ok(exit.exit_country.as_deref());
        }
        Ok(self
            .home_exits
            .iter()
            .find(|exit| exit.id == selected_id)
            .and_then(|exit| exit.exit_country.as_deref()))
    }
}
