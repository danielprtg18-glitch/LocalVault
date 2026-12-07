use std::{
    fs::{self, File, Metadata},
    io,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use tempfile::NamedTempFile;

fn check_link(metadata: &Metadata) -> Result<()> {
    ensure!(!metadata.file_type().is_symlink(), "symlinks are forbidden");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Windows reparse points are forbidden"
        );
    }
    Ok(())
}

fn checked(path: &Path, missing_leaf: bool) -> Result<PathBuf> {
    ensure!(path.file_name().is_some(), "a file path is required");
    let mut full = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir()?
    };
    for part in path.components() {
        match part {
            Component::ParentDir => anyhow::bail!("parent traversal is forbidden"),
            Component::CurDir => {}
            Component::Normal(name) => {
                #[cfg(windows)]
                {
                    let name = name.to_string_lossy();
                    ensure!(
                        !name.contains(':') && !name.ends_with(['.', ' ']),
                        "unsafe Windows path component"
                    );
                    let device = name
                        .split('.')
                        .next()
                        .unwrap_or_default()
                        .trim_end()
                        .to_ascii_uppercase();
                    ensure!(
                        !matches!(
                            device.as_str(),
                            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                        ) && !["COM", "LPT"].iter().any(|prefix| {
                            device.strip_prefix(prefix).is_some_and(|suffix| {
                                matches!(
                                    suffix,
                                    "0" | "1"
                                        | "2"
                                        | "3"
                                        | "4"
                                        | "5"
                                        | "6"
                                        | "7"
                                        | "8"
                                        | "9"
                                        | "¹"
                                        | "²"
                                        | "³"
                                )
                            })
                        }),
                        "Windows device paths are forbidden"
                    );
                }
                full.push(name);
            }
            Component::Prefix(prefix) => {
                #[cfg(windows)]
                ensure!(
                    matches!(prefix.kind(), std::path::Prefix::Disk(_)),
                    "only local drive paths are supported"
                );
                full.push(prefix.as_os_str());
            }
            Component::RootDir => {
                ensure!(path.is_absolute(), "drive-relative paths are forbidden");
                full.push(part.as_os_str());
            }
        }
    }

    ensure!(full.is_absolute(), "absolute path resolution failed");
    for ancestor in full.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        // A Windows drive prefix alone is relative to the drive's current directory.
        if !ancestor.is_absolute() {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                check_link(&metadata)
                    .with_context(|| format!("unsafe path {}", ancestor.display()))?;
                if ancestor == full {
                    ensure!(!missing_leaf, "destination already exists");
                    ensure!(metadata.is_file(), "input must be a regular file");
                } else {
                    ensure!(metadata.is_dir(), "parent must be a directory");
                }
            }
            Err(error)
                if ancestor == full && missing_leaf && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("checking {}", ancestor.display()));
            }
        }
    }
    Ok(full)
}

#[cfg(unix)]
fn same_identity(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

pub fn input(path: &Path) -> Result<File> {
    let path = checked(path, false)?;
    #[cfg(unix)]
    let before = fs::symlink_metadata(&path)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the reparse point itself, not its target; deny concurrent writes/deletes.
        options.custom_flags(0x0020_0000).share_mode(1);
    }
    let file = options.open(&path)?;
    let opened = file.metadata()?;
    check_link(&opened)?;
    ensure!(opened.is_file(), "input must be a regular file");
    checked(&path, false)?;
    #[cfg(unix)]
    ensure!(
        same_identity(&before, &opened)
            && same_identity(&opened, &fs::symlink_metadata(&path)?),
        "input identity changed during open"
    );
    Ok(file)
}

pub struct Staged {
    path: PathBuf,
    temp: NamedTempFile,
    #[cfg(unix)]
    parent_identity: Metadata,
}

impl Staged {
    pub fn new(path: &Path) -> Result<Self> {
        let path = checked(path, true)?;
        let parent = path.parent().context("missing destination parent")?;
        #[cfg(unix)]
        let parent_identity = fs::symlink_metadata(parent)?;
        let temp = tempfile::Builder::new()
            .prefix(".localvault-stage-")
            .tempfile_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
            ensure!(
                same_identity(&parent_identity, &fs::symlink_metadata(parent)?),
                "destination parent changed during staging"
            );
        }
        checked(&path, true)?;
        Ok(Self {
            path,
            temp,
            #[cfg(unix)]
            parent_identity,
        })
    }

    pub fn file(&mut self) -> &mut File {
        self.temp.as_file_mut()
    }

    pub fn commit(self) -> Result<()> {
        self.temp.as_file().sync_all()?;
        checked(&self.path, true)?;
        #[cfg(unix)]
        {
            let parent = self.path.parent().context("missing destination parent")?;
            ensure!(
                same_identity(&self.parent_identity, &fs::symlink_metadata(parent)?),
                "destination parent changed before publication"
            );
            ensure!(
                same_identity(
                    &self.temp.as_file().metadata()?,
                    &fs::symlink_metadata(self.temp.path())?
                ),
                "staging file identity changed"
            );
        }
        self.temp
            .persist_noclobber(&self.path)
            .context("publishing completed file")?;
        #[cfg(unix)]
        File::open(self.path.parent().context("missing destination parent")?)?
            .sync_all()
            .context("output published, but syncing its directory failed")?;
        Ok(())
    }
}
