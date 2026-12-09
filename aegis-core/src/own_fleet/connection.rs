//! Chain-aware projection. Only the ingress is dialable; all authentication
//! fields and exit metadata come from its signed direct target.
use super::{Error, Fleet, Server, ServerRole};

impl Fleet {
    /// Resolve a signed member without changing the signed model. A projected
    /// Server is transport input, never a new signed manifest or trust binding.
    pub fn connection_server(&self, id: &str, now: u64) -> Result<Server, Error> {
        self.check_time(now)?;
        let ingress = self
            .servers
            .iter()
            .find(|server| server.id == id)
            .ok_or(Error::Format)?;
        let ServerRole::FirstHop { next_server_id } = &ingress.role else {
            return Ok(ingress.clone());
        };
        let exit = self
            .servers
            .iter()
            .find(|server| server.id == *next_server_id)
            .ok_or(Error::Format)?;
        if !exit.role.is_direct() {
            return Err(Error::Format);
        }
        let mut connection = exit.clone();
        connection.id = ingress.id.clone();
        connection.relay = ingress.relay;
        connection.enrollment = ingress.enrollment;
        Ok(connection)
    }

    /// Targets referenced by an ingress are never direct candidates, even if a
    /// saved preference names them. Other unreferenced direct relays retain the
    /// owner's signed order. No automatic bypass from an ingress to its exit.
    pub fn connection_plan(&self, now: u64) -> Result<Vec<Server>, Error> {
        self.check_time(now)?;
        self.servers
            .iter()
            .filter(|candidate| {
                !self.servers.iter().any(|server| {
                    matches!(&server.role,
                ServerRole::FirstHop { next_server_id } if next_server_id == &candidate.id)
                })
            })
            .map(|server| self.connection_server(&server.id, now))
            .collect()
    }
}
