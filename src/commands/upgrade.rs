//! Loader-v3 upgrades from an existing buffer. The Squads vault is both the
//! signing authority and the recipient of any excess lamports.

use crate::provision::build_squads_transaction_message;
use crate::squads::{TransactionMessage, VaultTransactionMessage};
use crate::verification::{hex_lower, parse_programdata, BPF_LOADER_UPGRADEABLE_ID as LOADER};
use eyre::{ensure, eyre, Result, WrapErr};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;

const RENT: Pubkey = Pubkey::from_str_const("SysvarRent111111111111111111111111111111111");
const CLOCK: Pubkey = Pubkey::from_str_const("SysvarC1ock11111111111111111111111111111111");
const UPGRADE: [u8; 4] = 3u32.to_le_bytes();

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Upgrade {
    pub(super) program: Pubkey,
    pub(super) buffer: Pubkey,
}

impl Upgrade {
    fn programdata(self) -> Pubkey {
        Pubkey::find_program_address(&[self.program.as_ref()], &LOADER).0
    }

    pub(super) fn message(self, vault: Pubkey) -> Result<TransactionMessage> {
        // solana-loader-v3-interface 9.0.0, instruction::upgrade.
        let ix = Instruction::new_with_bytes(
            LOADER,
            &UPGRADE,
            vec![
                AccountMeta::new(self.programdata(), false),
                AccountMeta::new(self.program, false),
                AccountMeta::new(self.buffer, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(RENT, false),
                AccountMeta::new_readonly(CLOCK, false),
                AccountMeta::new_readonly(vault, true),
            ],
        );
        let message = build_squads_transaction_message(&vault, &[ix], &[])?;
        // Only the spill and authority may share an address.
        ensure!(message.account_keys.len() == 7, "Upgrade accounts overlap");
        Ok(message)
    }

    pub(super) fn recognize(message: &VaultTransactionMessage, vault: Pubkey) -> Option<Self> {
        let [ix] = message.instructions.as_slice() else {
            return None;
        };
        let [_, program, buffer, _, _, _, _] = ix.account_indexes.as_slice() else {
            return None;
        };
        let target = Self {
            program: *message.account_keys.get(usize::from(*program))?,
            buffer: *message.account_keys.get(usize::from(*buffer))?,
        };
        (*message == target.message(vault).ok()?.into()).then_some(target)
    }

    /// Read all three accounts from the same bank. The loader checks authority
    /// at execution but does not commit to a hash of the buffer contents.
    pub(super) fn verify(self, rpc: &RpcClient, vault: Pubkey, expected: &str) -> Result<usize> {
        let programdata = self.programdata();
        let accounts = rpc
            .get_multiple_accounts(&[self.program, programdata, self.buffer])
            .wrap_err("Cannot read program, ProgramData and buffer")?;
        let [Some(program), Some(data), Some(buffer)] = accounts.as_slice() else {
            return Err(eyre!("Missing program, ProgramData or buffer account"));
        };
        ensure!(
            program.owner == LOADER && program.executable,
            "Expected an executable loader-v3 program"
        );
        ensure!(
            data.owner == LOADER && !data.executable,
            "Invalid ProgramData owner or executable flag"
        );
        ensure!(
            buffer.owner == LOADER && !buffer.executable,
            "Invalid buffer owner or executable flag"
        );
        verify_data(
            &program.data,
            &data.data,
            &buffer.data,
            programdata,
            vault,
            expected,
        )
    }
}

fn verify_data(
    program: &[u8],
    data: &[u8],
    buffer: &[u8],
    programdata: Pubkey,
    vault: Pubkey,
    expected: &str,
) -> Result<usize> {
    ensure!(
        program.strip_prefix(&2u32.to_le_bytes()) == Some(programdata.as_ref()),
        "Program does not reference its derived ProgramData account"
    );
    let (authority, deployed) = parse_programdata(data)?;
    ensure!(
        authority == Some(vault),
        "Program upgrade authority must be vault {vault}"
    );
    // Buffer tag, Some(authority), authority, then the exact uploaded bytes.
    let payload = buffer
        .strip_prefix(&[1, 0, 0, 0, 1])
        .and_then(|bytes| bytes.strip_prefix(vault.as_ref()))
        .ok_or_else(|| eyre!("Expected a loader-v3 buffer controlled by vault {vault}"))?;
    ensure!(
        payload.starts_with(b"\x7fELF"),
        "Buffer does not contain an ELF program"
    );
    ensure!(
        payload.len() <= deployed.len(),
        "Buffer exceeds ProgramData capacity. Extend the program before upgrading."
    );
    let actual = hex_lower(&solana_sha256_hasher::hash(payload).to_bytes());
    ensure!(
        actual.eq_ignore_ascii_case(expected),
        "Buffer SHA-256 mismatch. Check the buffer and independently verify the release binary."
    );
    Ok(payload.len())
}

/// Independent inputs from the signer. The digest is never inferred from RPC.
pub(crate) struct UpgradeRequest {
    pub program: Pubkey,
    pub buffer: Option<Pubkey>,
    pub sha256: Option<String>,
}

impl UpgradeRequest {
    pub(super) fn check_target(&self, target: Upgrade) -> Result<()> {
        ensure!(
            self.program == target.program,
            "Program ID mismatch. Expected {}, proposal targets {}",
            self.program,
            target.program
        );
        ensure!(
            self.buffer.is_none_or(|key| key == target.buffer),
            "Buffer does not match proposal"
        );
        Ok(())
    }

    pub(super) fn confirm(
        &self,
        rpc: &RpcClient,
        mainnet: bool,
        multisig: Pubkey,
        target: Upgrade,
        rejecting: bool,
    ) -> Result<()> {
        use super::transaction_generation::confirm_action;
        use crate::output::Output;
        use crate::verification::{program_warnings, verify_squads_program};

        self.check_target(target)?;
        let vault = crate::squads::get_vault_pda(&multisig, 0).0;
        Output::field("Upgrade multisig", &multisig.to_string());
        Output::field("Program ID", &target.program.to_string());
        Output::field("Buffer", &target.buffer.to_string());
        Output::field("Upgrade authority and rent recipient", &vault.to_string());
        let ms = crate::provision::fetch_squads_multisig(rpc, &multisig, "upgrade multisig")?;
        warn_about_multisig(multisig, &ms);
        if rejecting {
            Output::info("Rejection only. No binary verification is required.");
        } else {
            let expected = self.sha256.as_deref().ok_or_else(|| {
                eyre!("Supply --sha256 from the independently verified release binary")
            })?;
            ensure!(
                expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
                "Expected 64 hex digits for SHA-256"
            );
            let warnings = program_warnings(&verify_squads_program(rpc)?, mainnet);
            ensure!(
                warnings.is_empty(),
                "Squads verification failed. {}",
                warnings.join(" ")
            );
            let len = target.verify(rpc, vault, expected)?;
            Output::field("Verified buffer SHA-256", expected);
            Output::field("Program bytes", &len.to_string());
        }
        ensure!(
            confirm_action("Confirm this program upgrade action?", false),
            "Program upgrade action requires explicit confirmation"
        );
        Ok(())
    }
}

pub(super) fn warn_about_multisig(address: Pubkey, ms: &crate::squads::Multisig) {
    for warning in crate::verification::multisig_safety_warnings(ms) {
        crate::output::Output::warning(&format!("{address}: {warning}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_the_exact_upgrade_for_this_vault() {
        let vault = Pubkey::new_unique();
        let target = Upgrade {
            program: Pubkey::new_unique(),
            buffer: Pubkey::new_unique(),
        };
        let message: VaultTransactionMessage = target.message(vault).unwrap().into();
        assert_eq!(Upgrade::recognize(&message, vault), Some(target));
        assert_eq!(Upgrade::recognize(&message, Pubkey::new_unique()), None);
        let reject = |change: fn(&mut VaultTransactionMessage)| {
            let mut altered = message.clone();
            change(&mut altered);
            assert_eq!(Upgrade::recognize(&altered, vault), None);
        };
        reject(|m| m.instructions[0].data.push(0));
        reject(|m| m.instructions[0].program_id_index = 0);
        reject(|m| m.instructions[0].account_indexes[0] = 0);
        reject(|m| m.instructions[0].account_indexes[2] = u8::MAX);
        reject(|m| m.instructions[0].account_indexes[3] = 1);
        reject(|m| m.instructions[0].account_indexes[6] = 1);
        reject(|m| m.num_writable_non_signers += 1);
        reject(|m| m.instructions.push(m.instructions[0].clone()));
        reject(|m| m.account_keys.push(Pubkey::new_unique()));
        assert!(Upgrade {
            buffer: vault,
            ..target
        }
        .message(vault)
        .is_err());
    }

    #[test]
    fn verifies_program_link_authorities_capacity_and_exact_bytes() {
        let vault = Pubkey::new_unique();
        let address = Pubkey::new_unique();
        let program = [2u32.to_le_bytes().as_slice(), address.as_ref()].concat();
        let data = [
            3u32.to_le_bytes().as_slice(),
            &[0; 8],
            &[1],
            vault.as_ref(),
            &[0; 10],
        ]
        .concat();
        let payload = b"\x7fELFtest\0";
        let buffer = [1u32.to_le_bytes().as_slice(), &[1], vault.as_ref(), payload].concat();
        let digest = hex_lower(&solana_sha256_hasher::hash(payload).to_bytes());
        let verify = |p: &[u8], d: &[u8], b: &[u8]| verify_data(p, d, b, address, vault, &digest);
        assert_eq!(verify(&program, &data, &buffer).unwrap(), payload.len());
        let error = verify_data(&program, &data, &buffer, address, vault, &"0".repeat(64))
            .unwrap_err()
            .to_string();
        assert!(error.contains("SHA-256 mismatch"));
        assert!(!error.contains(&digest));
        assert!(verify(&program, &data, &buffer[..buffer.len() - 1]).is_err());
        assert!(verify(&program, &data, &buffer[..36]).is_err());
        assert!(verify(&program, &data[..44], &buffer).is_err());
        assert!(verify(&program, &data[..data.len() - 2], &buffer).is_err());
        for offset in [0, 4] {
            let mut bad = program.clone();
            bad[offset] ^= 1;
            assert!(verify(&bad, &data, &buffer).is_err());
        }
        for offset in [0, 12, 13] {
            let mut bad = data.clone();
            bad[offset] ^= 1;
            assert!(verify(&program, &bad, &buffer).is_err());
        }
        for offset in [0, 4, 5, 37, 42] {
            let mut bad = buffer.clone();
            bad[offset] ^= 1;
            assert!(verify(&program, &data, &bad).is_err());
        }
    }
}
