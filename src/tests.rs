use super::*;
use std::fs;

fn invoke(args: &[&Path], password: &str) -> Result<()> {
    let args = args
        .iter()
        .map(|path| path.as_os_str().to_owned())
        .collect::<Vec<_>>();
    run(&args, |_| Ok(Zeroizing::new(password.to_owned())))
}

const PASS: &str = "synthetic test password";

fn fixture_dir() -> Result<tempfile::TempDir> {
    // macOS commonly sets TMPDIR underneath the /var symlink.
    #[cfg(unix)]
    let directory = std::env::temp_dir().canonicalize()?;
    #[cfg(windows)]
    let directory = std::env::temp_dir();
    Ok(tempfile::tempdir_in(directory)?)
}

#[test]
fn round_trip_backup_restore_and_no_overwrite() -> Result<()> {
    let dir = fixture_dir()?;
    let empty = dir.path().join("empty");
    let data = dir.path().join("uji-秘密.bin");
    let vault = dir.path().join("vault");
    let backup = dir.path().join("backup");
    let restored = dir.path().join("restored");
    let output = dir.path().join("output");
    let payload = (0..CHUNK + 31).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    fs::write(&empty, [])?;
    fs::write(&data, &payload)?;
    invoke(&[Path::new("create"), &vault, &empty, &data], PASS)?;
    let original = fs::read(&vault)?;
    assert!(
        !original
            .windows("uji-秘密.bin".len())
            .any(|bytes| bytes == "uji-秘密.bin".as_bytes())
    );
    invoke(&[Path::new("verify"), &vault], PASS)?;
    invoke(&[Path::new("backup"), &vault, &backup], PASS)?;
    fs::remove_file(&vault)?;
    invoke(&[Path::new("restore"), &backup, &restored], PASS)?;
    assert_eq!(original, fs::read(&restored)?);
    invoke(
        &[Path::new("extract"), &restored, Path::new("2"), &output],
        PASS,
    )?;
    assert_eq!(fs::read(&output)?, payload);
    assert!(
        invoke(
            &[Path::new("extract"), &restored, Path::new("1"), &output],
            PASS
        )
        .is_err()
    );
    assert_eq!(fs::read(&output)?, payload);
    let empty_out = dir.path().join("empty-out");
    invoke(
        &[Path::new("extract"), &restored, Path::new("1"), &empty_out],
        PASS,
    )?;
    assert_eq!(fs::metadata(&empty_out)?.len(), 0);
    Ok(())
}

#[test]
fn rejects_bad_password_tampering_and_truncation() -> Result<()> {
    let dir = fixture_dir()?;
    let data = dir.path().join("file");
    let vault = dir.path().join("vault");
    let damaged = dir.path().join("damaged");
    let output = dir.path().join("output");
    fs::write(&data, vec![42; CHUNK * 2])?;
    invoke(&[Path::new("create"), &vault, &data], PASS)?;
    assert!(invoke(&[Path::new("verify"), &vault], "incorrect password").is_err());
    let original = fs::read(&vault)?;
    let mut modified = original.clone();
    modified[100] ^= 1;
    let mut trailing = original.clone();
    trailing.push(0);
    let mut oversized = original.clone();
    oversized[43..47].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut reordered = original.clone();
    let first_size = u32::from_be_bytes(original[43..47].try_into()?) as usize;
    let start = 47 + first_size;
    let frame = 4 + CHUNK + 16;
    reordered[start..start + frame].copy_from_slice(&original[start + frame..start + 2 * frame]);
    reordered[start + frame..start + 2 * frame].copy_from_slice(&original[start..start + frame]);
    for (case, data) in [
        ("bit flip", modified.as_slice()),
        ("missing final frame", &original[..original.len() - 20]),
        ("truncated final tag", &original[..original.len() - 1]),
        ("trailing junk", trailing.as_slice()),
        ("oversized prefix", oversized.as_slice()),
        ("reordered chunks", reordered.as_slice()),
    ] {
        fs::write(&damaged, data)?;
        assert!(
            invoke(
                &[Path::new("extract"), &damaged, Path::new("1"), &output],
                PASS
            )
            .is_err(),
            "{case}"
        );
        assert!(
            invoke(&[Path::new("restore"), &damaged, &output], PASS).is_err(),
            "{case}"
        );
        assert!(!output.exists(), "{case}");
        assert!(
            !fs::read_dir(dir.path())?.any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".localvault-stage-")),
            "{case}"
        );
    }
    assert!(
        invoke(
            &[Path::new("extract"), &vault, Path::new("3"), &output],
            PASS
        )
        .is_err()
    );
    assert!(!output.exists());
    Ok(())
}

#[test]
fn rejects_parent_traversal_and_directory_inputs() -> Result<()> {
    let dir = fixture_dir()?;
    let vault = dir.path().join("vault");
    let outside = dir.path().join("outside");
    assert!(paths::input(dir.path()).is_err());
    assert!(paths::input(&dir.path().join("folder/../file")).is_err());
    assert!(Staged::new(&dir.path().join("folder/../outside")).is_err());
    assert!(!outside.exists());
    assert!(!vault.exists());
    Ok(())
}

#[test]
fn concurrent_publish_accepts_only_one_writer() -> Result<()> {
    let dir = fixture_dir()?;
    let output = dir.path().join("file");
    let mut first = Staged::new(&output)?;
    let mut second = Staged::new(&output)?;
    first.file().write_all(b"first")?;
    second.file().write_all(b"second")?;
    let barrier = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            barrier.wait();
            first.commit()
        });
        barrier.wait();
        let second = second.commit();
        (first.join().unwrap(), second)
    });
    assert_ne!(first.is_ok(), second.is_ok());
    let expected: &[u8] = if first.is_ok() { b"first" } else { b"second" };
    assert_eq!(fs::read(output)?, expected);
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlink_leaf_and_parent() -> Result<()> {
    let dir = fixture_dir()?;
    let actual = dir.path().join("actual");
    fs::create_dir(&actual)?;
    let source = actual.join("file");
    fs::write(&source, b"fixture")?;
    let alias = dir.path().join("alias");
    let leaf = dir.path().join("leaf");
    std::os::unix::fs::symlink(&actual, &alias)?;
    std::os::unix::fs::symlink(&source, &leaf)?;
    assert!(paths::input(&leaf).is_err());
    assert!(paths::input(&alias.join("file")).is_err());
    assert!(Staged::new(&alias.join("outside")).is_err());
    assert!(Staged::new(&leaf).is_err());
    assert!(!actual.join("outside").exists());
    Ok(())
}

#[cfg(windows)]
#[test]
fn rejects_windows_device_stream_and_drive_relative_paths() {
    for path in [
        "NUL",
        "CON.txt",
        "file:stream",
        "C:relative",
        "LPT¹.log",
        "x. ",
        r"\rooted",
    ] {
        assert!(Staged::new(Path::new(path)).is_err(), "{path}");
    }
}

#[cfg(unix)]
#[test]
fn rejects_replaced_destination_parent() -> Result<()> {
    let dir = fixture_dir()?;
    let parent = dir.path().join("parent");
    let moved = dir.path().join("moved");
    fs::create_dir(&parent)?;
    let mut stage = Staged::new(&parent.join("output"))?;
    stage.file().write_all(b"synthetic")?;
    fs::rename(&parent, &moved)?;
    fs::create_dir(&parent)?;
    assert!(stage.commit().is_err());
    assert!(!parent.join("output").exists());
    assert!(!moved.join("output").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn staging_permissions_are_private() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = fixture_dir()?;
    let mut stage = Staged::new(&dir.path().join("output"))?;
    assert_eq!(stage.file().metadata()?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn abandoned_stage_does_not_publish() -> Result<()> {
    let dir = fixture_dir()?;
    let output = dir.path().join("output");
    {
        let mut stage = Staged::new(&output)?;
        stage.file().write_all(b"synthetic partial output")?;
    }
    assert!(!output.exists());
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[test]
#[ignore = "extended authenticated parser mutation campaign"]
fn mutation_campaign() -> Result<()> {
    let dir = fixture_dir()?;
    let data = dir.path().join("source");
    let vault = dir.path().join("vault");
    let damaged = dir.path().join("damaged");
    fs::write(&data, b"synthetic payload")?;
    invoke(&[Path::new("create"), &vault, &data], PASS)?;
    let original = fs::read(&vault)?;
    for offset in 0..original.len() {
        let mut changed = original.clone();
        changed[offset] ^= 1;
        fs::write(&damaged, changed)?;
        assert!(
            invoke(&[Path::new("verify"), &damaged], PASS).is_err(),
            "accepted mutation at {offset}"
        );
    }
    Ok(())
}
