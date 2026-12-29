//! Loader-v3 upgrades from an existing buffer. The Squads vault is both the
//! signing authority and the recipient of any excess lamports.

use crate::output::Output;
use crate::provision::build_squads_transaction_message;
use crate::squads::{TransactionMessage, VaultTransactionMessage};
use crate::verification::{parse_programdata, program_hash, BPF_LOADER_UPGRADEABLE_ID as LOADER};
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
    pub(super) fn verify<'a>(
        self,
        rpc: &RpcClient,
        vault: Pubkey,
        expected: &'a str,
    ) -> Result<VerifiedUpgrade<'a>> {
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
        let len = verify_data(
            &program.data,
            &data.data,
            &buffer.data,
            programdata,
            vault,
            expected,
        )?;
        Ok(VerifiedUpgrade {
            target: self,
            vault,
            expected,
            len,
        })
    }
}

/// The loader consumes the buffer. Verify ProgramData against the signer's
/// original program hash after execution.
pub(super) struct VerifiedUpgrade<'a> {
    target: Upgrade,
    vault: Pubkey,
    pub(super) expected: &'a str,
    len: usize,
}

impl VerifiedUpgrade<'_> {
    pub(super) fn reverify(&self, rpc: &RpcClient) -> Result<()> {
        self.target.verify(rpc, self.vault, self.expected)?;
        Output::info("Reverified upgrade buffer before execution.");
        Ok(())
    }

    pub(super) fn verify_deployment(&self, rpc: &RpcClient, slot: u64) -> Result<()> {
        use crate::constants::{
            CONFIRMATION_POLL_INTERVAL_MS, CONFIRMATION_TIMEOUT_MS, MAX_ACCOUNT_RETRIES,
        };
        use std::time::{Duration, Instant};

        let address = self.target.programdata();
        // A load-balanced endpoint can lag behind the node that confirmed the transaction.
        let deadline = Instant::now() + Duration::from_millis(CONFIRMATION_TIMEOUT_MS);
        let mut errors = 0;
        let response = loop {
            let response = rpc.get_account_with_commitment(&address, rpc.commitment());
            let retry = match &response {
                Ok(r) => r.context.slot < slot,
                Err(_) => {
                    errors += 1;
                    errors < MAX_ACCOUNT_RETRIES
                }
            };
            if !retry || Instant::now() >= deadline {
                break response.wrap_err_with(|| format!("Cannot read ProgramData {address}"))?;
            }
            std::thread::sleep(Duration::from_millis(CONFIRMATION_POLL_INTERVAL_MS));
        };
        ensure!(
            response.context.slot >= slot,
            "RPC is at slot {}, behind execution slot {slot}",
            response.context.slot
        );
        let data = response
            .value
            .ok_or_else(|| eyre!("Missing ProgramData {address}"))?;
        ensure!(
            data.owner == LOADER && !data.executable,
            "Invalid ProgramData account {address}"
        );
        self.check_deployed_bytes(&data.data, slot)?;
        Output::field("Verified deployed SHA-256", self.expected);
        Output::field("Verified upgrade authority", &self.vault.to_string());
        Output::field("Verified deployment slot", &slot.to_string());
        Ok(())
    }

    fn check_deployed_bytes(&self, data: &[u8], slot: u64) -> Result<()> {
        let (deployed_slot, authority, bytes) = parse_programdata(data)?;
        ensure!(
            deployed_slot == slot,
            "ProgramData slot {deployed_slot} differs from execution slot {slot}"
        );
        ensure!(
            authority == Some(self.vault),
            "Deployed upgrade authority differs from vault {}",
            self.vault
        );
        ensure!(
            program_hash(bytes).eq_ignore_ascii_case(self.expected),
            "Deployed SHA-256 mismatch"
        );
        Ok(())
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
    let (_, authority, deployed) = parse_programdata(data)?;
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
    ensure!(
        program_hash(payload).eq_ignore_ascii_case(expected),
        "Buffer SHA-256 mismatch. Check the buffer and run `solana-verify get-executable-hash` on the trusted release binary."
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
    ) -> Result<Option<VerifiedUpgrade<'_>>> {
        use super::transaction_generation::confirm_action;
        use crate::verification::{program_warnings, verify_squads_program};

        self.check_target(target)?;
        let vault = crate::squads::get_vault_pda(&multisig, 0).0;
        Output::field("Upgrade multisig", &multisig.to_string());
        Output::field("Program ID", &target.program.to_string());
        Output::field("Buffer", &target.buffer.to_string());
        Output::field("Upgrade authority and rent recipient", &vault.to_string());
        let ms = crate::provision::fetch_squads_multisig(rpc, &multisig, "upgrade multisig")?;
        warn_about_multisig(multisig, &ms);
        let verified = if rejecting {
            Output::info("Rejection only. No binary verification is required.");
            None
        } else {
            let expected = self.sha256.as_deref().ok_or_else(|| {
                eyre!("Supply --sha256 from `solana-verify get-executable-hash` on the trusted release binary")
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
            let verified = target.verify(rpc, vault, expected)?;
            Output::field("Verified buffer SHA-256", expected);
            Output::field("Buffer payload bytes", &verified.len.to_string());
            Some(verified)
        };
        ensure!(
            confirm_action("Confirm this program upgrade action?", false),
            "Program upgrade action requires explicit confirmation"
        );
        Ok(verified)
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

    // solana-verify get-executable-hash on b"\x7fELFt\0st\0\0".
    const DIGEST: &str = "013ee22f4772103ce3bd5ec9d581ac66ce387f9876031debe6cba68a174bb818";

    fn deployment_rpc(slots: &[u64]) -> RpcClient {
        use serde_json::json;
        use solana_rpc_client_api::request::RpcRequest;

        // ProgramData at slot 1, authority [7; 32], ELF matching DIGEST.
        let data = "AwAAAAEAAAAAAAAAAQcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHf0VMRnQAc3QAAA==";
        let replies = slots.iter().map(|slot| {
            let account = (*slot >= 1).then(|| {
                json!({
                    "lamports": 1, "data": [data, "base64"], "owner": LOADER.to_string(),
                    "executable": false, "rentEpoch": 1
                })
            });
            (
                RpcRequest::GetAccountInfo,
                json!({"context": {"slot": slot}, "value": account}),
            )
        });
        RpcClient::new_mock_with_mocks_map("succeeds", replies.collect())
    }

    fn verified_upgrade(expected: &str) -> VerifiedUpgrade<'_> {
        VerifiedUpgrade {
            target: Upgrade {
                program: Pubkey::new_unique(),
                buffer: Pubkey::new_unique(),
            },
            vault: Pubkey::new_from_array([7; 32]),
            expected,
            len: 10,
        }
    }

    #[test]
    fn deployment_waits_for_rpc_to_reach_execution_slot() {
        verified_upgrade(DIGEST)
            .verify_deployment(&deployment_rpc(&[0, 0, 0, 2]), 1)
            .unwrap();
    }

    #[test]
    fn failed_verification_reports_confirmed_execution_and_cause() {
        use super::super::transaction_generation::send_vault_execution;
        use solana_keypair::Keypair;
        use solana_message::{v0::Message, VersionedMessage};
        use solana_rpc_client_api::request::RpcRequest;
        use solana_signer::Signer;
        use solana_transaction::versioned::VersionedTransaction;

        let payer = Keypair::new();
        let msg = Message::try_compile(&payer.pubkey(), &[], &[], Default::default()).unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(msg), &[&payer]).unwrap();
        let unreadable = RpcClient::new_mock_with_mocks_map(
            "succeeds",
            (0..crate::constants::MAX_ACCOUNT_RETRIES)
                .map(|_| (RpcRequest::GetAccountInfo, serde_json::Value::Null))
                .collect(),
        );
        for (rpc, cause) in [
            (deployment_rpc(&[1]), "Deployed SHA-256 mismatch"),
            (unreadable, "AccountNotFound"),
        ] {
            let wrong_hash = "0".repeat(64);
            let error =
                send_vault_execution(&rpc, &tx, "Proposal", Some(verified_upgrade(&wrong_hash)))
                    .unwrap_err()
                    .to_string();
            assert!(error.contains("Upgrade executed at slot 1"), "{error}");
            assert!(error.contains(&tx.signatures[0].to_string()), "{error}");
            assert!(error.contains(cause), "{error}");
        }
    }

    #[test]
    fn deployment_checks_program_hash_slot_and_authority() {
        let binary = b"\x7fELFt\0st\0\0";
        let digest = DIGEST.to_uppercase();
        let verified = verified_upgrade(&digest);
        let slot = 0x1234_u64;
        let mut data = [
            3u32.to_le_bytes().as_slice(),
            &slot.to_le_bytes(),
            &[1],
            verified.vault.as_ref(),
            binary,
        ]
        .concat();
        verified.check_deployed_bytes(&data, slot).unwrap();
        verified
            .check_deployed_bytes(&data[..data.len() - 2], slot)
            .unwrap();
        assert!(verified
            .check_deployed_bytes(&data[..data.len() - 3], slot)
            .is_err());
        data.extend_from_slice(&[0; 8]);
        verified.check_deployed_bytes(&data, slot).unwrap();
        assert!(verified.check_deployed_bytes(&data, slot + 1).is_err());
        for offset in [0, 12, 13, 45, 45 + binary.len() - 1, data.len() - 1] {
            let mut changed = data.clone();
            changed[offset] ^= 1;
            assert!(
                verified.check_deployed_bytes(&changed, slot).is_err(),
                "offset {offset}"
            );
        }
    }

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
    fn verifies_program_link_authorities_capacity_and_program_hash() {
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
        let payload = b"\x7fELFt\0st\0";
        let buffer = [1u32.to_le_bytes().as_slice(), &[1], vault.as_ref(), payload].concat();
        let verify = |p: &[u8], d: &[u8], b: &[u8]| verify_data(p, d, b, address, vault, DIGEST);
        assert_eq!(verify(&program, &data, &buffer).unwrap(), payload.len());
        // A raw file checksum must not be accepted as an alternative.
        let raw = "de2c80b79a5cc2cc780cdc0dfccb299383d805ff52bf28da9d058a645bfdad37";
        let error = verify_data(&program, &data, &buffer, address, vault, raw)
            .unwrap_err()
            .to_string();
        assert!(error.contains("SHA-256 mismatch"));
        assert!(!error.contains(DIGEST));
        assert!(verify(&program, &data, &buffer[..buffer.len() - 1]).is_ok());
        assert!(verify(&program, &data, &buffer[..buffer.len() - 2]).is_err());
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
