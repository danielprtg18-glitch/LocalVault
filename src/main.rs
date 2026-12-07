#[path = "crypto.rs"]
mod crypto;
#[path = "paths.rs"]
mod paths;

use std::{
    ffi::OsString,
    fs::File,
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use crypto::{CHUNK, Decoder, Encoder};
use paths::Staged;
use zeroize::Zeroizing;

type Listing = Vec<(u64, Zeroizing<String>)>;

const MAX_NAME: usize = 4096;
const USAGE: &str = "LocalVault 0.1.0
Usage:
  localvault create VAULT FILE [FILE ...]
  localvault list VAULT
  localvault verify VAULT
  localvault extract VAULT INDEX DESTINATION
  localvault backup VAULT BACKUP
  localvault restore BACKUP VAULT

INDEX starts at 1. Destination files must be new.";

fn create(vault: &Path, inputs: &[OsString], password: &[u8]) -> Result<()> {
    let mut stage = Staged::new(vault)?;
    let mut output = BufWriter::new(stage.file());
    let mut encoder = Encoder::new(&mut output, password)?;
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
    for path in inputs.iter().map(Path::new) {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("source filename must be valid UTF-8")?;
        check_name(name)?;
        let mut source = paths::input(path)?;
        let size = source.metadata()?.len();
        let mut remaining = size;
        let mut metadata = Zeroizing::new(Vec::with_capacity(8 + name.len()));
        metadata.extend_from_slice(&size.to_be_bytes());
        metadata.extend_from_slice(name.as_bytes());
        encoder.frame(&metadata)?;
        while remaining > 0 {
            let count = remaining.min(CHUNK as u64) as usize;
            source
                .read_exact(&mut chunk[..count])
                .context("reading source data")?;
            encoder.frame(&chunk[..count])?;
            remaining -= count as u64;
        }
        ensure!(source.read(&mut [0; 1])? == 0, "source grew while reading");
    }
    encoder.finish()?;
    output.flush()?;
    drop(output);
    stage.commit()
}

fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_NAME,
        "invalid filename length"
    );
    ensure!(
        name != "." && name != ".." && !name.contains(['/', '\\', '\0']),
        "invalid filename"
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Scan {
    List,
    Verify,
    Extract(u32),
}

fn scan(
    input: &mut File,
    password: &[u8],
    action: Scan,
    mut stage: Option<&mut Staged>,
) -> Result<Listing> {
    let mut decoder = Decoder::new(BufReader::new(input), password)?;
    let mut index = 0u32;
    let mut listing = Vec::new();
    let mut listing_size = 0usize;
    while let Some(metadata) = decoder.frame(MAX_NAME + 8)? {
        ensure!(metadata.len() > 8, "invalid file metadata");
        let (length, name) = metadata.split_at(8);
        let mut remaining = u64::from_be_bytes(length.try_into()?);
        let name = std::str::from_utf8(name).context("invalid filename encoding")?;
        check_name(name)?;
        index = index.checked_add(1).context("too many file entries")?;
        if matches!(action, Scan::List) {
            listing_size += name.len();
            ensure!(
                listing_size <= 16 * 1024 * 1024 && index <= 100_000,
                "listing exceeds display limit"
            );
            listing.push((remaining, Zeroizing::new(name.to_owned())));
        }
        while remaining > 0 {
            let count = remaining.min(CHUNK as u64) as usize;
            let chunk = decoder
                .frame(count)?
                .context("stream ended inside a file")?;
            ensure!(chunk.len() == count, "invalid file frame length");
            if matches!(action, Scan::Extract(target) if target == index) {
                stage
                    .as_mut()
                    .context("missing extract output")?
                    .file()
                    .write_all(&chunk)?;
            }
            remaining -= count as u64;
        }
    }
    ensure!(index > 0, "vault contains no files");
    if let Scan::Extract(target) = action {
        ensure!(target > 0 && target <= index, "file index does not exist");
    }
    Ok(listing)
}

pub fn list_entries(vault: &Path, password: &[u8]) -> Result<Listing> {
    scan(&mut paths::input(vault)?, password, Scan::List, None)
}

fn copy_verified(source: &Path, destination: &Path, password: &[u8]) -> Result<()> {
    let mut source = paths::input(source)?;
    let mut stage = Staged::new(destination)?;
    io::copy(&mut source, stage.file())?;
    stage.file().rewind()?;
    scan(stage.file(), password, Scan::Verify, None)?;
    stage.commit()
}

pub fn run(
    args: &[OsString],
    password: impl FnOnce(bool) -> Result<Zeroizing<String>>,
) -> Result<()> {
    match args {
        [cmd, vault, inputs @ ..] if cmd == "create" && !inputs.is_empty() => {
            create(Path::new(vault), inputs, password(true)?.as_bytes())
        }
        [cmd, vault] if cmd == "list" || cmd == "verify" => {
            let action = if cmd == "list" {
                Scan::List
            } else {
                Scan::Verify
            };
            let password = password(false)?;
            if matches!(action, Scan::List) {
                let listing = list_entries(Path::new(vault), password.as_bytes())?;
                let mut stdout = io::stdout().lock();
                for (number, (size, name)) in listing.iter().enumerate() {
                    writeln!(stdout, "{}\t{}\t{:?}", number + 1, size, name.as_str())?;
                }
            } else {
                scan(
                    &mut paths::input(Path::new(vault))?,
                    password.as_bytes(),
                    action,
                    None,
                )?;
            }
            Ok(())
        }
        [cmd, vault, index, destination] if cmd == "extract" => {
            let index = index.to_str().context("invalid index")?.parse::<u32>()?;
            ensure!(index > 0, "index must start at 1");
            let mut input = paths::input(Path::new(vault))?;
            let password = password(false)?;
            // Authenticate the full vault before creating a plaintext temporary file.
            scan(&mut input, password.as_bytes(), Scan::Verify, None)?;
            input.rewind()?;
            let mut stage = Staged::new(Path::new(destination))?;
            scan(
                &mut input,
                password.as_bytes(),
                Scan::Extract(index),
                Some(&mut stage),
            )?;
            stage.commit()
        }
        [cmd, source, destination] if cmd == "backup" || cmd == "restore" => copy_verified(
            Path::new(source),
            Path::new(destination),
            password(false)?.as_bytes(),
        ),
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "--version" || cmd == "-V" => {
            println!("localvault {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => anyhow::bail!("invalid arguments\n{USAGE}"),
    }
}

fn prompt(confirm: bool) -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password("Vault password: ")?);
    ensure!(!password.is_empty(), "password cannot be empty");
    if confirm {
        ensure!(
            password.chars().count() >= 12,
            "use at least 12 characters for a new vault"
        );
        let repeated = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
        ensure!(*password == *repeated, "passwords do not match");
    }
    Ok(password)
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match run(&args, prompt) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("localvault: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
