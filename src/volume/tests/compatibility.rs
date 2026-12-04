use std::path::Path;

use super::password;
use crate::{CipherId, Volume};

#[test]
fn reads_vaults_written_by_the_v0_1_4_release() {
    // The v0.1.4 CLI wrote these complete vaults with its default password KDF.
    // For each cipher it ran `create <cipher>.luna --size 8KiB --chunk-size 4KiB
    // --metadata-capacity 1MiB --cipher <cipher>`, followed by
    // `add <cipher>.luna message.txt --dest legacy/message.txt`.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.1.4");
    let public_password = password(b"public v0.1.4 fixture");
    // The final 16 bytes occupy a second record with a different authenticated position.
    let expected = b"0123456789abcdef".repeat(257);

    for (name, cipher) in [
        ("chacha.luna", CipherId::XChaCha20Poly1305),
        ("aes.luna", CipherId::Aes256GcmSiv),
    ] {
        let vault = Volume::open_container_read_only(&fixtures.join(name), &public_password)
            .unwrap_or_else(|error| panic!("opening v0.1.4 {name}: {error}"));
        let info = vault.info().unwrap();
        assert_eq!(info.cipher, cipher);
        assert!(!info.redundancy_degraded);
        let message = vault.extract_file("legacy/message.txt").unwrap();
        assert_eq!(message.as_slice(), expected.as_slice());
    }
}
