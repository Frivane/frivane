# aegis-own-server-policy

The installer and the relay share the rules for accepting an Own Server package. A package identifies its architecture, build number, installer and server digests, and signing key. A signature may be cryptographically valid even when the signer has no authority to issue a release.

- [Trust policy](src/lib.rs) selects the compiled release keys. The release list holds one public key. Laboratory keys are restricted to debug builds.
- [Manifest](src/manifest.rs) defines the signed message and identity fields. [Build floor](src/build_floor.rs) tracks the package version boundary across updates.
- [Certificate time](src/certificate_time.rs) and [route grace](src/route_grace.rs) contain separate lifecycle rules. Changes to either can affect devices installed before an update.

The [provisioner](../aegis-provision/README.md) checks packages before installation. The [server](../aegis-server/README.md) also consumes the lifecycle policy. Run `cargo test --locked -p aegis-own-server-policy --lib` from the workspace root when changing these rules.
