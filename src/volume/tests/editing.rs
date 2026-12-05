use super::{TEST_CIPHERS, TestPath, create_test_vault_with_cipher, flip_byte_in_file, password};
use crate::{
    VaultError, Volume,
    volume::{
        chunk_io::{RECORD_NONCE_LEN, record_offset},
        metadata::{METADATA_COPY_COUNT, SnapshotWritePhase, inject_snapshot_failure},
    },
};

#[test]
fn moving_a_directory_preserves_every_file_and_its_revision() {
    for cipher in TEST_CIPHERS {
        let backing = TestPath::file("move-vault-directory");
        let mut volume = create_test_vault_with_cipher(&backing.path, cipher);
        let contents = vec![0x7a; 4097];
        let source = "Drafts/nested/text.txt";
        volume.add_file(source, &contents).unwrap();
        volume.mkdir("Drafts/empty").unwrap();
        volume.mkdir("Archive").unwrap();
        let revision = volume.file_revision(source).unwrap();
        let allocation = volume.catalog.find(source).unwrap().start_chunk;
        let before = volume.info().unwrap();
        let reader = volume.open_file_reader(source).unwrap();

        for destination in [
            "Archive",
            "archive",
            "Drafts",
            "Drafts/nested/moved",
            "missing/moved",
        ] {
            assert!(volume.move_entry("Drafts", destination).is_err());
        }
        assert_eq!(volume.info().unwrap(), before);
        let mut buffer = [0; 1];
        assert_eq!(reader.read_at(4096, &mut buffer).unwrap(), 1);
        assert_eq!(buffer, [0x7a]);

        volume.move_entry("Drafts", "drafts").unwrap();
        volume.move_entry("drafts", "Archive/drafts").unwrap();
        let target = "Archive/drafts/nested/text.txt";
        assert_eq!(volume.catalog.find(target).unwrap().start_chunk, allocation);
        assert_eq!(volume.info().unwrap().data_used, before.data_used);
        assert_eq!(
            volume.info().unwrap().metadata_generation,
            before.metadata_generation + 2
        );
        assert!(matches!(
            reader.read_at(0, &mut buffer),
            Err(VaultError::ReaderRevoked(_))
        ));
        drop(volume);

        let mut reopened =
            Volume::open_container_read_only(&backing.path, &password(b"test password")).unwrap();
        assert!(reopened.stat("Drafts").is_err());
        assert!(reopened.stat("drafts").is_err());
        assert!(reopened.stat("Archive/drafts/empty").unwrap().is_directory);
        assert_eq!(reopened.file_revision(target).unwrap(), revision);
        assert_eq!(reopened.extract_file(target).unwrap().as_slice(), contents);
        assert!(matches!(
            reopened.move_entry("Archive", "NewArchive"),
            Err(VaultError::ReadOnly)
        ));
    }
}

#[test]
fn publishing_checks_both_revisions_and_moves_the_staged_contents() {
    for cipher in TEST_CIPHERS {
        let backing = TestPath::file("publish-vault-file");
        let mut volume = create_test_vault_with_cipher(&backing.path, cipher);
        volume.add_file("live", b"previous").unwrap();
        let stale_destination = volume.file_revision("live").unwrap();
        volume.remove("live", false).unwrap();
        volume.add_file("live", b"previous").unwrap();
        let destination = volume.file_revision("live").unwrap();
        let retired_chunk = volume.catalog.find("live").unwrap().start_chunk;

        volume.add_file("draft", b"abandoned draft").unwrap();
        let stale_source = volume.file_revision("draft").unwrap();
        volume.remove("draft", false).unwrap();
        volume.add_file("draft", b"updated").unwrap();
        volume.mkdir("folder").unwrap();
        let source = volume.file_revision("draft").unwrap();
        let staged_chunk = volume.catalog.find("draft").unwrap().start_chunk;
        let previous_reader = volume.open_file_reader("live").unwrap();
        let generation = volume.info().unwrap().metadata_generation;

        for (expected_source, expected_destination) in [
            (&stale_source, Some(&destination)),
            (&source, Some(&stale_destination)),
            (&source, None),
        ] {
            assert!(matches!(
                volume.publish_file("draft", expected_source, "live", expected_destination),
                Err(VaultError::EntryChanged)
            ));
        }
        assert!(matches!(
            volume.publish_file("draft", &source, "missing", Some(&destination)),
            Err(VaultError::EntryChanged)
        ));
        for (path, expected_destination) in [
            ("draft", Some(&source)),
            ("folder", Some(&destination)),
            ("missing/child", None),
        ] {
            assert!(
                volume
                    .publish_file("draft", &source, path, expected_destination)
                    .is_err()
            );
        }
        assert_eq!(volume.info().unwrap().metadata_generation, generation);
        let mut buffer = [0; 8];
        assert_eq!(previous_reader.read_at(0, &mut buffer).unwrap(), 8);
        assert_eq!(&buffer, b"previous");

        volume
            .publish_file("draft", &source, "live", Some(&destination))
            .unwrap();
        assert_eq!(volume.info().unwrap().metadata_generation, generation + 1);
        assert!(volume.stat("draft").is_err());
        assert_eq!(volume.file_revision("live").unwrap(), source);
        assert_eq!(
            volume.catalog.find("live").unwrap().start_chunk,
            staged_chunk
        );
        assert!(matches!(
            previous_reader.read_at(0, &mut buffer),
            Err(VaultError::ReaderRevoked(_))
        ));
        volume.add_file("reuse", b"after commit").unwrap();
        assert_eq!(
            volume.catalog.find("reuse").unwrap().start_chunk,
            retired_chunk
        );

        volume
            .publish_file("live", &source, "finished", None)
            .unwrap();
        drop(volume);
        let reopened =
            Volume::open_container_read_only(&backing.path, &password(b"test password")).unwrap();
        assert!(reopened.stat("live").is_err());
        assert_eq!(reopened.file_revision("finished").unwrap(), source);
        assert_eq!(
            reopened.extract_file("finished").unwrap().as_slice(),
            b"updated"
        );
    }
}

#[test]
fn a_staged_file_must_authenticate_before_it_can_replace_a_file() {
    for cipher in TEST_CIPHERS {
        let backing = TestPath::file("publish-damaged-vault-file");
        let mut volume = create_test_vault_with_cipher(&backing.path, cipher);
        volume.add_file("live", b"previous").unwrap();
        volume.add_file("draft", &[0x10; 4097]).unwrap();
        let source = volume.file_revision("draft").unwrap();
        let destination = volume.file_revision("live").unwrap();
        let before = volume.info().unwrap();
        let second = volume.catalog.find("draft").unwrap().start_chunk + 1;
        let physical = volume.physical_chunk_for_data_chunk(second).unwrap();
        let ciphertext =
            record_offset(physical, volume.chunk_size, cipher).unwrap() + RECORD_NONCE_LEN as u64;
        flip_byte_in_file(&volume.file, ciphertext);

        assert!(matches!(
            volume.publish_file("draft", &source, "live", Some(&destination)),
            Err(VaultError::Corrupt(_))
        ));
        assert_eq!(volume.info().unwrap(), before);
        assert_eq!(volume.file_revision("draft").unwrap(), source);
        assert_eq!(volume.file_revision("live").unwrap(), destination);
        assert_eq!(volume.extract_file("live").unwrap().as_slice(), b"previous");
    }
}

#[test]
fn an_interrupted_replacement_recovers_one_complete_catalog() {
    for cipher in TEST_CIPHERS {
        for failed_copy in 0..METADATA_COPY_COUNT {
            let backing = TestPath::file("publish-interrupted-vault-file");
            let mut volume = create_test_vault_with_cipher(&backing.path, cipher);
            volume.add_file("live", b"previous").unwrap();
            volume.add_file("draft", b"updated").unwrap();
            let source = volume.file_revision("draft").unwrap();
            let destination = volume.file_revision("live").unwrap();
            let free_before = volume.allocator.free_chunks();
            let retired_chunk = volume.catalog.find("live").unwrap().start_chunk;
            let generation = volume.info().unwrap().metadata_generation;
            let first_slot = (generation as usize + 1) % METADATA_COPY_COUNT;
            let fail_before_first_head = failed_copy == first_slot;
            let _failure = inject_snapshot_failure(failed_copy, SnapshotWritePhase::PublishingHead);

            assert!(matches!(
                volume.publish_file("draft", &source, "live", Some(&destination)),
                Err(VaultError::CommitUncertain(_))
            ));
            assert!(matches!(volume.info(), Err(VaultError::Poisoned(_))));
            assert_eq!(volume.allocator.free_chunks(), free_before);
            drop(volume);

            let mut recovered =
                Volume::open_container(&backing.path, &password(b"test password")).unwrap();
            assert!(!recovered.info().unwrap().redundancy_degraded);
            let contents = recovered.extract_file("live").unwrap();
            if fail_before_first_head {
                assert_eq!(contents.as_slice(), b"previous");
                assert_eq!(recovered.file_revision("draft").unwrap(), source);
                assert_eq!(recovered.file_revision("live").unwrap(), destination);
            } else {
                assert_eq!(contents.as_slice(), b"updated");
                assert_eq!(recovered.file_revision("live").unwrap(), source);
                assert!(recovered.stat("draft").is_err());
                recovered.add_file("reuse", b"after repair").unwrap();
                assert_eq!(
                    recovered.catalog.find("reuse").unwrap().start_chunk,
                    retired_chunk
                );
            }
        }
    }
}
