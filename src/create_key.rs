//! Only the Squads creation key can be saved. The setup member is ephemeral.
use crate::{output::Output, utils::get_config_path, vanity::Search};
use eyre::{ensure, eyre, Result};
use solana_keypair::{read_keypair, write_keypair, Keypair};
use solana_signer::Signer;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Check an existing key before any prompts, but defer grinding until after setup.
pub(crate) fn prepare(
    path: Option<PathBuf>,
    search: Search,
) -> Result<impl FnOnce() -> Result<Keypair>> {
    let existing = match &path {
        Some(path) => load(path, &search)?,
        None => None,
    };
    Ok(move || {
        if let Some(key) = existing {
            return Ok(key);
        }
        let key = search.generate()?;
        if let Some(path) = path {
            save_new(&path, &key)?;
            Output::info(&format!("Saved creation keypair to {}", path.display()));
        }
        Ok(key)
    })
}

fn load(path: &Path, search: &Search) -> Result<Option<Keypair>> {
    let name = path.display();
    match path.symlink_metadata() {
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "Expected a regular creation keypair file at {name}"
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            check_destination(path, &get_config_path()?)?;
            Output::warning(&format!(
                "No creation keypair found at {name}. This will generate new addresses. If retrying, check the path before continuing."
            ));
            return Ok(None);
        }
        Err(e) => return Err(eyre!("Cannot inspect {name}: {e}")),
    }
    let file = File::open(path).map_err(|e| eyre!("Cannot open {name}: {e}"))?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    ensure!(
        metadata.permissions().mode() & 0o077 == 0,
        "Restrict the creation keypair to its owner with chmod 600 {name}"
    );
    ensure!(
        metadata.len() <= 4096,
        "Oversized creation keypair file at {name}"
    );
    let key = read_keypair(&mut file.take(4096))
        .map_err(|_| eyre!("Invalid Solana creation keypair in {name}"))?;
    ensure!(
        search.matches(&key.pubkey()),
        "Creation keypair in {name} does not match the requested vanity patterns"
    );
    Output::info(&format!("Reusing creation keypair from {name}"));
    Ok(Some(key))
}

fn check_destination(path: &Path, config: &Path) -> Result<()> {
    let name = path.display();
    // Check the directory before starting a potentially long search.
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| eyre!("Missing directory for {name}"))?
        .canonicalize()
        .map_err(|e| eyre!("Cannot access directory for {name}: {e}"))?;
    ensure!(
        parent.is_dir() && !parent.metadata()?.permissions().readonly(),
        "Choose a writable directory for {name}"
    );
    if path.file_name() == config.file_name()
        && config
            .parent()
            .is_some_and(|p| p.canonicalize().is_ok_and(|dir| dir == parent))
    {
        return Err(eyre!(
            "Choose a creation keypair path separate from the CLI config"
        ));
    }
    Ok(())
}

fn save_new(path: &Path, key: &Keypair) -> Result<()> {
    let name = path.display();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .map_err(|e| eyre!("Cannot create keypair file {name}: {e}"))?;
    write_keypair(key, &mut file)
        .map_err(|e| eyre!("Cannot write creation keypair to {name}: {e}"))?;
    file.sync_all()
        .map_err(|e| eyre!("Cannot sync creation keypair at {name}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Commands};
    use clap::Parser;
    use std::fs;

    fn search(args: &[&str]) -> Search {
        let Some(Commands::Create { vanity, .. }) =
            Cli::parse_from(["tool", "create"].into_iter().chain(args.iter().copied())).command
        else {
            panic!("expected create");
        };
        vanity.into_search().unwrap()
    }

    #[test]
    fn save_once_and_reuse_without_overwriting() {
        let path = std::env::temp_dir().join(format!("create-{}.json", Keypair::new().pubkey()));
        let generate = prepare(Some(path.clone()), search(&[])).unwrap();
        assert!(!path.exists());
        let key = generate().unwrap();
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let original = fs::read(&path).unwrap();
        let error = save_new(&path, &Keypair::new()).unwrap_err();
        let cause = File::create_new(&path).unwrap_err();
        assert!(error.to_string().contains(&cause.to_string()));
        let multisig = crate::squads::get_multisig_pda(&key.pubkey()).0.to_string();
        let wrong = if multisig.starts_with('A') { "B" } else { "A" };
        let filter = |prefix: &str| search(&["--multisig-starts-with", prefix]);
        assert!(prepare(Some(path.clone()), filter(wrong)).is_err());
        let reuse = prepare(Some(path.clone()), filter(&multisig[..1])).unwrap();
        assert_eq!(reuse().unwrap().pubkey(), key.pubkey());
        assert!(fs::read(&path).unwrap() == original);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_key_files_never_fall_back_to_generation() {
        let dir = std::env::temp_dir().join(format!("key-test-{}", Keypair::new().pubkey()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("bad.json");
        let search = search(&[]);
        assert!(check_destination(&path, &path).is_err());
        assert!(load(&dir, &search).is_err());
        assert!(load(&dir.join("missing/key.json"), &search).is_err());
        save_new(&path, &Keypair::new()).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load(&path, &search).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(load(&link, &search).is_err());
        }
        fs::write(&path, [0u8; 4097]).unwrap();
        assert!(load(&path, &search)
            .err()
            .unwrap()
            .to_string()
            .contains("Oversized"));
        for bad in ["", "garbage", "[1,2,3]"] {
            fs::write(&path, bad).unwrap();
            assert!(load(&path, &search).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), bad);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
