//! Outer Solana transactions. Squads stores its own message format inside them.

use eyre::{ensure, Result};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_message::{v1, VersionedMessage};
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

// V1 defaults both limits to zero. Upgrades load the buffer and ProgramData
// together, so keep the former 64 MiB ceiling.
const fn budget(units: u32) -> v1::TransactionConfig {
    v1::TransactionConfig::empty()
        .with_compute_unit_limit(units)
        .with_loaded_accounts_data_size_limit(64 * 1024 * 1024)
}

// Priority fees are total lamports per transaction.
pub(crate) const CREATE_MULTISIG: v1::TransactionConfig =
    budget(crate::constants::CREATE_MULTISIG_COMPUTE_UNITS).with_priority_fee(250);
pub(crate) const CREATE_PROPOSAL: v1::TransactionConfig =
    budget(crate::constants::DEFAULT_COMPUTE_UNITS).with_priority_fee(1_500);
pub(crate) const VOTE_OR_EXECUTE: v1::TransactionConfig = budget(200_000);
pub(crate) const CREATE_REKEY: v1::TransactionConfig = budget(400_000);
pub(crate) const TRANSFER: v1::TransactionConfig = budget(3_000);

pub(crate) fn compile(
    payer: &Pubkey,
    instructions: &[Instruction],
    blockhash: Hash,
    config: v1::TransactionConfig,
) -> Result<v1::Message> {
    let message = v1::Message::try_compile_with_config(payer, instructions, blockhash, config)?;
    message.validate()?;
    // Message::size excludes the version byte and the trailing signatures.
    let bytes = 1
        + message.size()
        + usize::from(message.header.num_required_signatures) * v1::SIGNATURE_SIZE;
    ensure!(
        bytes <= v1::MAX_TRANSACTION_SIZE,
        "Transaction needs {bytes} bytes, exceeding the v1 limit of {}",
        v1::MAX_TRANSACTION_SIZE
    );
    Ok(message)
}

pub(crate) fn sign(message: v1::Message, signers: &[&dyn Signer]) -> Result<VersionedTransaction> {
    Ok(VersionedTransaction::try_new(
        VersionedMessage::V1(message),
        signers,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_instruction::AccountMeta;
    use solana_keypair::Keypair;

    #[test]
    fn v1_budgets_preserve_cli_costs() {
        for (config, units, fee) in [
            (CREATE_MULTISIG, 50_000, Some(250)),
            (CREATE_PROPOSAL, 300_000, Some(1_500)),
            (VOTE_OR_EXECUTE, 200_000, None),
            (CREATE_REKEY, 400_000, None),
            (TRANSFER, 3_000, None),
        ] {
            assert_eq!(config.compute_unit_limit, Some(units));
            assert_eq!(config.priority_fee, fee);
            assert_eq!(
                config.loaded_accounts_data_size_limit,
                Some(64 * 1024 * 1024)
            );
        }
    }

    #[test]
    fn signed_size_includes_the_version_and_every_signature() {
        let payer = Keypair::new();
        let member = Keypair::new();
        for signers in [vec![&payer as &dyn Signer], vec![&member, &payer]] {
            let accounts = signers
                .iter()
                .map(|s| AccountMeta::new_readonly(s.pubkey(), true))
                .collect();
            let mut ix = Instruction::new_with_bytes(Pubkey::new_unique(), &[], accounts);
            let build = |ix| compile(&payer.pubkey(), &[ix], Hash::default(), VOTE_OR_EXECUTE);
            let overhead =
                1 + build(ix.clone()).unwrap().size() + signers.len() * v1::SIGNATURE_SIZE;
            ix.data.resize(v1::MAX_TRANSACTION_SIZE - overhead, 0);
            let tx = sign(build(ix.clone()).unwrap(), &signers).unwrap();
            let bytes = tx.message.serialize();
            assert_eq!(bytes[0], v1::V1_PREFIX);
            assert_eq!(
                bytes.len() + tx.signatures.len() * v1::SIGNATURE_SIZE,
                v1::MAX_TRANSACTION_SIZE
            );
            assert_eq!(tx.signatures[0], payer.sign_message(&bytes));
            if signers.len() == 2 {
                assert_eq!(tx.signatures[1], member.sign_message(&bytes));
            }
            ix.data.push(0);
            assert!(build(ix).unwrap_err().to_string().contains("4097 bytes"));
        }
    }

    #[test]
    fn reject_too_many_accounts_before_signing() {
        let accounts = (0..v1::MAX_ADDRESSES)
            .map(|_| AccountMeta::new_readonly(Pubkey::new_unique(), false))
            .collect();
        let ix = Instruction::new_with_bytes(Pubkey::new_unique(), &[], accounts);
        assert!(compile(
            &Pubkey::new_unique(),
            &[ix],
            Hash::default(),
            VOTE_OR_EXECUTE
        )
        .is_err());
    }
}
