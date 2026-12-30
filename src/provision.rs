use crate::constants::*;
use crate::squads::{
    deserialize_squads_account, get_multisig_pda, get_program_config_pda, get_proposal_pda,
    get_transaction_pda, get_vault_pda, CompiledInstruction, InstructionData, Member,
    MessageAddressTableLookup, MultisigCreateArgsV2, MultisigCreateProposalAccounts,
    MultisigCreateProposalArgs, MultisigCreateProposalData, MultisigCreateTransaction,
    MultisigCreateV2Accounts, MultisigCreateV2Data, MultisigExecuteTransactionAccounts,
    MultisigExecuteTransactionArgs, MultisigVoteOnProposalAccounts, MultisigVoteOnProposalArgs,
    ProgramConfig, SmallVec, TransactionMessage, VaultTransactionCreateArgs,
    VaultTransactionCreateArgsData, CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR,
    EXECUTE_TRANSACTION_DISCRIMINATOR, MULTISIG_ACCOUNT_DISCRIMINATOR,
    PROGRAM_CONFIG_ACCOUNT_DISCRIMINATOR, PROPOSAL_ACCOUNT_DISCRIMINATOR,
    SQUADS_MULTISIG_PROGRAM_ID, VAULT_TRANSACTION_ACCOUNT_DISCRIMINATOR,
};
use crate::transaction;

use crate::utils::{decode_permissions, get_network_display};
use colored::Colorize;
use eyre::{eyre, WrapErr};
use indicatif::ProgressBar;
use inquire::Confirm;
use solana_commitment_config::CommitmentConfig;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0, v1::Message, AddressLookupTableAccount};
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_rpc_client_api::client_error::{Error as ClientError, ErrorKind as ClientErrorKind};
use solana_rpc_client_api::config::{
    RpcAccountInfoConfig, RpcSendTransactionConfig, UiAccountEncoding,
};
use solana_rpc_client_api::request::{RpcError, RpcResponseErrorData};
use solana_rpc_client_api::response::RpcSimulateTransactionResult;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use std::str::FromStr;
use std::time::Duration;

/// Creates an RPC client with consistent commitment configuration
pub fn create_rpc_client(url: &str) -> RpcClient {
    RpcClient::new_with_commitment(url, CommitmentConfig::confirmed())
}

// Decode explicitly so malformed data is an error, never a missing account.
pub(crate) fn account_read_config(rpc: &RpcClient) -> RpcAccountInfoConfig {
    RpcAccountInfoConfig {
        encoding: Some(UiAccountEncoding::Base64Zstd),
        commitment: Some(rpc.commitment()),
        ..Default::default()
    }
}

/// Fetch a multisig account and validate owner + Anchor discriminator before deserializing.
/// Use for any multisig address that originates from user input.
pub fn fetch_squads_multisig(
    rpc_client: &RpcClient,
    address: &Pubkey,
    account_kind: &str,
) -> eyre::Result<crate::squads::Multisig> {
    fetch_squads_multisig_if_present(rpc_client, address, account_kind)?
        .ok_or_else(|| eyre!("Failed to fetch {account_kind} {address}: AccountNotFound"))
}

/// Only a confirmed null response means the address is available for creation.
pub(crate) fn fetch_squads_multisig_if_present(
    rpc_client: &RpcClient,
    address: &Pubkey,
    account_kind: &str,
) -> eyre::Result<Option<crate::squads::Multisig>> {
    let Some(acc) = rpc_client
        .get_ui_account_with_config(address, account_read_config(rpc_client))
        .wrap_err_with(|| format!("Failed to fetch {account_kind} {address}"))?
        .value
    else {
        return Ok(None);
    };
    let acc = acc
        .to_account()
        .ok_or_else(|| eyre!("Cannot decode {account_kind} {address}"))?;
    if acc.owner != SQUADS_MULTISIG_PROGRAM_ID {
        // The most common mix-up: pasting the feature gate account (the
        // multisig's vault PDA) instead of the multisig itself.
        if acc.owner == crate::feature_gate_program::FEATURE_GATE_PROGRAM_ID {
            let hint = find_multisig_for_feature_account(rpc_client, address)
                .map(|multisig| format!(" Its multisig is {multisig}."))
                .unwrap_or_default();
            return Err(eyre!(
                "{} {} is a feature gate account, not the multisig. Enter the multisig address the feature gate derives from (the feature gate is its vault 0).{}",
                account_kind,
                address,
                hint
            ));
        }
        if acc.owner == solana_system_interface::program::ID {
            return Err(eyre!(
                "{} {} is a plain system account (a wallet, or an unactivated feature gate), not a multisig. Enter the multisig address itself.",
                account_kind,
                address
            ));
        }
        return Err(eyre!(
            "{} {} is not owned by the Squads program (owner: {})",
            account_kind,
            address,
            acc.owner
        ));
    }
    let multisig: crate::squads::Multisig =
        deserialize_squads_account(&acc.data, MULTISIG_ACCOUNT_DISCRIMINATOR, account_kind)?;

    // Owner and discriminator only prove "some Squads multisig". Re-deriving the
    // address from create_key proves the body was not lifted from a different
    // multisig. Note what it does not prove: create_key and bump are public, so
    // an endpoint fabricating a body can echo them and still choose members,
    // threshold and transaction_index freely. Callers that depend on those
    // fields need their own corroboration.
    let (derived, derived_bump) = crate::squads::get_multisig_pda(&multisig.create_key);
    if derived != *address || derived_bump != multisig.bump {
        return Err(eyre!(
            "{} {} does not match the account it was read from: its create_key {} derives to {}. \
             Refusing to trust its members or threshold.",
            account_kind,
            address,
            multisig.create_key,
            derived
        ));
    }

    Ok(Some(multisig))
}

/// Fetch the vault transaction at `index`, authenticated: Squads-owned, and
/// recording this multisig, this index, and vault 0. Anything that shapes an
/// instruction the operator signs must come from here - the account keys and
/// header of this record become the remaining accounts of an execute.
pub fn fetch_vault_transaction(
    rpc_client: &RpcClient,
    multisig_address: &Pubkey,
    transaction_index: u64,
) -> eyre::Result<crate::squads::VaultTransaction> {
    let (transaction_pda, _) = get_transaction_pda(multisig_address, transaction_index);
    let data = get_squads_account_data_with_retry(rpc_client, &transaction_pda)?;
    let transaction: crate::squads::VaultTransaction = deserialize_squads_account(
        &data,
        VAULT_TRANSACTION_ACCOUNT_DISCRIMINATOR,
        "vault transaction",
    )
    .map_err(|e| eyre!("at {}: {}", transaction_pda, e))?;
    if transaction.multisig != *multisig_address
        || transaction.index != transaction_index
        || transaction.vault_index != 0
    {
        return Err(eyre!(
            "Vault transaction {} records multisig {} index {} vault {}, but was read as multisig {} index {} vault 0. Refusing to build an instruction from it.",
            transaction_pda,
            transaction.multisig,
            transaction.index,
            transaction.vault_index,
            multisig_address,
            transaction_index
        ));
    }
    Ok(transaction)
}

/// Fetch the proposal at `index`, authenticated the same way. Its status and
/// vote rosters decide what a signer is shown and which proposals are offered.
pub fn fetch_proposal(
    rpc_client: &RpcClient,
    multisig_address: &Pubkey,
    proposal_index: u64,
) -> eyre::Result<crate::squads::Proposal> {
    let (proposal_pda, _) = get_proposal_pda(multisig_address, proposal_index);
    let data = get_squads_account_data_with_retry(rpc_client, &proposal_pda)?;
    let proposal: crate::squads::Proposal =
        deserialize_squads_account(&data, PROPOSAL_ACCOUNT_DISCRIMINATOR, "proposal")?;
    if proposal.multisig != *multisig_address || proposal.transaction_index != proposal_index {
        return Err(eyre!(
            "Proposal {} records multisig {} index {}, but was read as multisig {} index {}. \
             Refusing to trust its status or vote counts.",
            proposal_pda,
            proposal.multisig,
            proposal.transaction_index,
            multisig_address,
            proposal_index
        ));
    }
    Ok(proposal)
}

/// Best-effort reverse lookup from a feature gate account to its multisig.
///
/// The vault-PDA derivation is one-way, but the transaction that activated the
/// feature was executed by the multisig, so its account keys contain it. Scan
/// the feature account's recent transactions for a key whose vault 0 derives
/// to the feature account; the match is proof, not a guess.
pub fn find_multisig_for_feature_account(
    rpc_client: &RpcClient,
    feature_account: &Pubkey,
) -> Option<Pubkey> {
    const MAX_TRANSACTIONS_SCANNED: usize = 5;

    let signatures = rpc_client
        .get_signatures_for_address(feature_account)
        .ok()?;
    for info in signatures.iter().take(MAX_TRANSACTIONS_SCANNED) {
        let Ok(signature) = solana_signature::Signature::from_str(&info.signature) else {
            continue;
        };
        let Ok(tx) = rpc_client.get_transaction_with_config(
            &signature,
            solana_rpc_client_api::config::RpcTransactionConfig {
                encoding: Some(
                    solana_transaction_status_client_types::UiTransactionEncoding::Base64,
                ),
                commitment: Some(rpc_client.commitment()),
                max_supported_transaction_version: Some(1),
                min_context_slot: None,
            },
        ) else {
            continue;
        };
        let Some(decoded) = tx.transaction.transaction.decode() else {
            continue;
        };
        for key in decoded.message.static_account_keys() {
            if get_vault_pda(key, 0).0 == *feature_account {
                return Some(*key);
            }
        }
        // Accounts referenced via address lookup tables are absent from the
        // static keys, but the RPC meta carries them already resolved.
        let loaded: Option<solana_transaction_status_client_types::UiLoadedAddresses> = tx
            .transaction
            .meta
            .as_ref()
            .and_then(|meta| Option::from(meta.loaded_addresses.clone()));
        if let Some(loaded) = loaded {
            for addr in loaded.writable.iter().chain(loaded.readonly.iter()) {
                let Ok(key) = Pubkey::from_str(addr) else {
                    continue;
                };
                if get_vault_pda(&key, 0).0 == *feature_account {
                    return Some(key);
                }
            }
        }
    }
    None
}

/// Compile `instructions` into a Squads `TransactionMessage` using Solana's official v0
/// message compiler, then translate the result into the Squads wire format.
///
/// `payer` becomes `account_keys[0]` - the required fee-payer/signer - matching Solana's
/// account-ordering invariant. For Squads inner messages this is the vault PDA that signs
/// via CPI. `address_lookup_table_accounts` lets callers pull accounts from on-chain lookup
/// tables; pass `&[]` to keep every account static.
///
/// The Squads inner message carries no blockhash of its own (it lives inside the outer
/// transaction), so a placeholder blockhash is supplied to the compiler and discarded.
pub fn build_squads_transaction_message(
    payer: &Pubkey,
    instructions: &[Instruction],
    address_lookup_table_accounts: &[AddressLookupTableAccount],
) -> eyre::Result<TransactionMessage> {
    let compiled = v0::Message::try_compile(
        payer,
        instructions,
        address_lookup_table_accounts,
        Hash::default(),
    )?;

    let num_signers = compiled.header.num_required_signatures;
    let num_writable_signers = num_signers
        .checked_sub(compiled.header.num_readonly_signed_accounts)
        .ok_or_else(|| eyre!("compiled message has more readonly signers than signers"))?;
    let total_accounts = u8::try_from(compiled.account_keys.len()).map_err(|_| {
        eyre!(
            "compiled message has {} accounts, exceeding the 255 a Squads message can encode",
            compiled.account_keys.len()
        )
    })?;
    let num_writable_non_signers = total_accounts
        .checked_sub(num_signers)
        .and_then(|non_signers| {
            non_signers.checked_sub(compiled.header.num_readonly_unsigned_accounts)
        })
        .ok_or_else(|| eyre!("compiled message header counts exceed account_keys length"))?;

    let instructions: Vec<CompiledInstruction> = compiled
        .instructions
        .into_iter()
        .map(|ix| CompiledInstruction {
            program_id_index: ix.program_id_index,
            account_indexes: SmallVec::from(ix.accounts),
            data: SmallVec::from(ix.data),
        })
        .collect();

    let address_table_lookups: Vec<MessageAddressTableLookup> = compiled
        .address_table_lookups
        .into_iter()
        .map(|lookup| MessageAddressTableLookup {
            account_key: lookup.account_key,
            writable_indexes: SmallVec::from(lookup.writable_indexes),
            readonly_indexes: SmallVec::from(lookup.readonly_indexes),
        })
        .collect();

    Ok(TransactionMessage {
        num_signers,
        num_writable_signers,
        num_writable_non_signers,
        account_keys: SmallVec::from(compiled.account_keys),
        instructions: SmallVec::from(instructions),
        address_table_lookups: SmallVec::from(address_table_lookups),
    })
}

/// Returns true for transient node/network errors worth retrying - not deterministic
/// failures like a preflight/program error.
fn is_transient_rpc_error(err: &ClientError) -> bool {
    match &*err.kind {
        ClientErrorKind::RpcError(RpcError::RpcResponseError { code, .. }) => {
            // -32005 node unhealthy, -32004 request timed out, -32603 internal error.
            *code == -32005 || *code == -32004 || *code == -32603
        }
        ClientErrorKind::Io(_) | ClientErrorKind::Reqwest(_) => true,
        _ => false,
    }
}

fn preflight_failure(err: &ClientError) -> Option<&str> {
    match &*err.kind {
        ClientErrorKind::RpcError(RpcError::RpcResponseError {
            message,
            data: RpcResponseErrorData::SendTransactionPreflightFailure(_),
            ..
        }) => Some(message),
        _ => None,
    }
}

pub fn send_and_confirm_transaction(
    transaction: &VersionedTransaction,
    rpc_client: &RpcClient,
) -> eyre::Result<String> {
    send_and_confirm_with_slot(transaction, rpc_client).map(|(signature, _)| signature)
}

pub(crate) fn send_and_confirm_with_slot(
    transaction: &VersionedTransaction,
    rpc_client: &RpcClient,
) -> eyre::Result<(String, u64)> {
    send_and_confirm_with_timeout(
        transaction,
        rpc_client,
        Duration::from_millis(CONFIRMATION_TIMEOUT_MS),
    )
}

fn send_and_confirm_with_timeout(
    transaction: &VersionedTransaction,
    rpc_client: &RpcClient,
    timeout: Duration,
) -> eyre::Result<(String, u64)> {
    let config = RpcSendTransactionConfig {
        skip_preflight: false,
        preflight_commitment: Some(rpc_client.commitment().commitment),
        // Leave max_retries unset so the RPC node rebroadcasts until the blockhash
        // expires; we poll for confirmation rather than resending ourselves.
        ..Default::default()
    };

    // Send, retrying transient node/network errors. A failed simulation gets a few
    // retries too: a node behind a load balancer may not have caught up with the
    // blockhash or with an account the previous transaction created.
    let mut signature = None;
    let mut last_send_err = None;
    for attempt in 0..MAX_TX_RETRIES {
        match rpc_client.send_transaction_with_config(transaction, config) {
            Ok(sig) => {
                signature = Some(sig);
                break;
            }
            Err(err) => {
                if let Some(reason) =
                    preflight_failure(&err).filter(|_| attempt < MAX_PREFLIGHT_RETRIES)
                {
                    println!(
                        "{}; retrying in case the RPC node is behind",
                        crate::output::scrub(reason).bright_yellow()
                    );
                    let delay = BASE_RETRY_DELAY_MS * 2_u64.pow(attempt as u32);
                    std::thread::sleep(Duration::from_millis(delay));
                    continue;
                }
                if let ClientErrorKind::RpcError(RpcError::RpcResponseError {
                    data:
                        RpcResponseErrorData::SendTransactionPreflightFailure(
                            RpcSimulateTransactionResult {
                                logs: Some(logs), ..
                            },
                        ),
                    ..
                }) = &*err.kind
                {
                    println!(
                        "Simulation logs:\n\n{}\n",
                        crate::output::scrub(&logs.join("\n")).bright_yellow()
                    );
                }
                if !is_transient_rpc_error(&err) {
                    return Err(eyre!("Failed to send transaction: {}", err));
                }
                println!(
                    "Transient send error (attempt {}/{}): {}",
                    attempt + 1,
                    MAX_TX_RETRIES,
                    err.to_string().bright_yellow()
                );
                last_send_err = Some(err);
                if attempt + 1 < MAX_TX_RETRIES {
                    let delay = BASE_RETRY_DELAY_MS * 2_u64.pow(attempt as u32);
                    std::thread::sleep(Duration::from_millis(delay));
                }
            }
        }
    }

    let signature = signature.ok_or_else(|| {
        eyre!(
            "Failed to send transaction after {} attempts: {}",
            MAX_TX_RETRIES,
            last_send_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        )
    })?;

    // Poll for confirmation until the timeout, tolerating transient polling errors.
    let confirmation_start = std::time::Instant::now();
    loop {
        match rpc_client.get_signature_statuses(&[signature]) {
            Ok(response) => {
                // The RPC context slot may be later than the transaction's own slot.
                match response.value.as_slice() {
                    [Some(status)] if status.satisfies_commitment(rpc_client.commitment()) => {
                        if let Some(e) = status.err.as_ref().or(status.status.as_ref().err()) {
                            return Err(eyre!("Transaction {} failed on-chain: {}", signature, e));
                        }
                        return Ok((signature.to_string(), status.slot));
                    }
                    [_] => {}
                    _ => {
                        return Err(eyre!(
                            "Invalid confirmation response for transaction {signature}"
                        ))
                    }
                }
            }
            Err(err) if !is_transient_rpc_error(&err) => {
                return Err(eyre!(
                    "Failed to confirm transaction {}: {}",
                    signature,
                    err
                ));
            }
            Err(_) => {}
        }

        if confirmation_start.elapsed() >= timeout {
            // A timeout is not a rejection - the transaction may still land.
            // Rerunning blindly would allocate a second proposal at the next index.
            return Err(eyre!(
                "Transaction {} was not confirmed within {}ms. It may still land. \
                 Check the signature and on-chain state before retrying.",
                signature,
                timeout.as_millis()
            ));
        }
        std::thread::sleep(Duration::from_millis(CONFIRMATION_POLL_INTERVAL_MS));
    }
}

/// Fetch a Squads-owned account with retry, rejecting any account the Squads
/// program does not own before returning its data. Callers decode by
/// discriminator, which establishes shape but not provenance - a discriminator
/// is a constant anyone can prepend to bytes. Validating the owner here keeps
/// that check in one place for every consumer.
pub fn get_squads_account_data_with_retry(
    rpc_client: &RpcClient,
    pubkey: &Pubkey,
) -> eyre::Result<Vec<u8>> {
    const MAX_RETRIES: usize = MAX_ACCOUNT_RETRIES;
    const BASE_DELAY_MS: u64 = BASE_ACCOUNT_RETRY_DELAY_MS;

    let mut last_error = None;

    for attempt in 0..MAX_RETRIES {
        if attempt > 0 {
            let delay = BASE_DELAY_MS * (2_u64.pow(attempt as u32 - 1));
            std::thread::sleep(Duration::from_millis(delay));
        }

        match rpc_client.get_ui_account_with_config(pubkey, account_read_config(rpc_client)) {
            Ok(response) => {
                let account = response
                    .value
                    .ok_or_else(|| eyre!("AccountNotFound: {pubkey}"))?
                    .to_account()
                    .ok_or_else(|| eyre!("Cannot decode Squads account {pubkey}"))?;
                if account.owner != SQUADS_MULTISIG_PROGRAM_ID {
                    return Err(eyre!(
                        "Account {} is not owned by the Squads program (owner: {}); \
                         refusing to decode it as Squads governance data",
                        pubkey,
                        account.owner
                    ));
                }
                return Ok(account.data);
            }
            Err(err) => {
                let is_retryable = match &*err.kind {
                    ClientErrorKind::RpcError(RpcError::RpcResponseError { code, .. }) => {
                        *code == -32005 || *code == -32004 || *code == -32603
                    }
                    ClientErrorKind::Io(_) => true,
                    ClientErrorKind::Reqwest(_) => true,
                    _ => false,
                };

                last_error = Some(err);

                if attempt == MAX_RETRIES - 1 || !is_retryable {
                    break;
                }
            }
        }
    }

    Err(eyre!(
        "Failed to get account data after {} attempts: {}",
        MAX_RETRIES,
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "Unknown error".to_string())
    ))
}
pub fn create_multisig(
    rpc_url: String,
    fee_payer_keypair: &dyn Signer,
    create_key: &Keypair,
    members: Vec<Member>,
    threshold: u16,
) -> eyre::Result<(Pubkey, String)> {
    let multisig_address = crate::squads::get_multisig_pda(&create_key.pubkey()).0;
    let vault_address = get_vault_pda(&multisig_address, 0).0;

    let transaction_creator = fee_payer_keypair.pubkey();

    println!();
    println!(
        "{}",
        "👀 Review Feature Gate Multisig Details"
            .bright_yellow()
            .bold()
    );
    println!();
    println!("{}: {}", "Network".cyan(), rpc_url.bright_white());
    println!(
        "{}: {}",
        "Program ID".cyan(),
        SQUADS_MULTISIG_PROGRAM_ID.to_string().bright_white()
    );
    println!(
        "{}: {}",
        "Fee Payer".cyan(),
        transaction_creator.to_string().bright_white()
    );
    println!();
    println!("{}", "⚙️ General Info".bright_white().bold());
    println!();
    println!(
        "{}: {}",
        "Feature Gate Multisig".cyan(),
        multisig_address.to_string().bright_white()
    );
    println!(
        "{}: {}",
        "Feature Gate ID".cyan(),
        vault_address.to_string().bright_white()
    );
    println!();
    println!("{}", "⚙️ Config Parameters".bright_white().bold());
    println!();
    println!(
        "{}: {}",
        "Members".cyan(),
        members.len().to_string().bright_green()
    );
    for (i, member) in members.iter().enumerate() {
        let perms = decode_permissions(member.permissions.mask);
        if perms.len() == 1 && perms[0] == "Initiate" {
            println!(
                "  {} Temporary Setup Keypair: {} ({})",
                "✓".bright_green(),
                member.key.to_string().bright_white(),
                "Initiate".bright_cyan()
            );
        } else {
            println!(
                "  {} Member {}: {} ({})",
                "✓".bright_green(),
                i + 1,
                member.key.to_string().bright_white(),
                perms.join(", ").bright_cyan()
            );
        }
    }
    println!();
    println!(
        "{}: {}",
        "Threshold".cyan(),
        threshold.to_string().bright_green()
    );
    println!();

    let proceed = if crate::utils::is_e2e_test_mode() {
        true
    } else {
        Confirm::new("Do you want to proceed?")
            .with_default(true)
            .prompt()?
    };
    if !proceed {
        println!("{}", "OK, aborting.".bright_red());
        return Err(eyre!("User aborted"));
    }
    println!();

    let rpc_client = create_rpc_client(&rpc_url);

    let progress = ProgressBar::new_spinner().with_message("Sending transactions...");
    progress.enable_steady_tick(Duration::from_millis(100));

    let blockhash = rpc_client
        .get_latest_blockhash()
        .map_err(|e| eyre::eyre!("Failed to get blockhash: {}", e))?;

    let multisig_key = get_multisig_pda(&create_key.pubkey());

    let program_config_pda = get_program_config_pda();

    let program_config = rpc_client
        .get_account(&program_config_pda.0)
        .map_err(|e| eyre::eyre!("Failed to fetch program config account: {}", e))?;

    let treasury = deserialize_squads_account::<ProgramConfig>(
        &program_config.data,
        PROGRAM_CONFIG_ACCOUNT_DISCRIMINATOR,
        "program config",
    )?
    .treasury;

    let message = transaction::compile(
        &transaction_creator,
        &[Instruction {
            accounts: MultisigCreateV2Accounts {
                create_key: create_key.pubkey(),
                creator: transaction_creator,
                multisig: multisig_key.0,
                system_program: solana_system_interface::program::ID,
                program_config: program_config_pda.0,
                treasury,
            }
            .to_account_metas(),
            data: MultisigCreateV2Data {
                args: MultisigCreateArgsV2 {
                    config_authority: None,
                    members,
                    threshold,
                    time_lock: 0,
                    memo: None,
                    rent_collector: None,
                },
            }
            .data()?,
            program_id: SQUADS_MULTISIG_PROGRAM_ID,
        }],
        blockhash,
        transaction::CREATE_MULTISIG,
    )
    .map_err(|e| eyre::eyre!("Failed to compile message: {}", e))?;

    let transaction = transaction::sign(message, &[fee_payer_keypair, create_key as &dyn Signer])
        .map_err(|e| eyre::eyre!("Failed to create transaction: {}", e))?;

    let signature = send_and_confirm_transaction(&transaction, &rpc_client)?;

    let network_display = get_network_display(&rpc_url);

    progress.finish_with_message(format!(
        "Multisig creation confirmed: {} ({})",
        signature.to_string().bright_green(),
        network_display
    ));

    Ok((multisig_key.0, signature))
}

/// Build a vault transaction and its proposal in a single v1 message.
pub fn create_transaction_and_proposal_message(
    fee_payer_pubkey: &Pubkey,
    contributor_pubkey: &Pubkey,
    multisig_address: &Pubkey,
    transaction_index: u64,
    vault_index: u8,
    transaction_message: TransactionMessage,
    recent_blockhash: Hash,
) -> eyre::Result<(Message, Pubkey, Pubkey)> {
    let (transaction_pda, _transaction_bump) =
        get_transaction_pda(multisig_address, transaction_index);
    let (proposal_pda, _proposal_bump) = get_proposal_pda(multisig_address, transaction_index);

    let instructions = [
        create_vault_transaction_create_instruction(
            multisig_address,
            &transaction_pda,
            contributor_pubkey,
            fee_payer_pubkey,
            vault_index,
            transaction_message,
        )?,
        create_proposal_create_instruction(
            multisig_address,
            &proposal_pda,
            contributor_pubkey,
            fee_payer_pubkey,
            transaction_index,
        )?,
    ];
    let message = transaction::compile(
        fee_payer_pubkey,
        &instructions,
        recent_blockhash,
        transaction::CREATE_PROPOSAL,
    )?;

    Ok((message, transaction_pda, proposal_pda))
}

fn create_vault_transaction_create_instruction(
    multisig_address: &Pubkey,
    transaction_pda: &Pubkey,
    creator: &Pubkey,
    rent_payer: &Pubkey,
    vault_index: u8,
    transaction_message: TransactionMessage,
) -> eyre::Result<Instruction> {
    let accounts = MultisigCreateTransaction {
        multisig: *multisig_address,
        transaction: *transaction_pda,
        creator: *creator,
        rent_payer: *rent_payer,
        system_program: solana_system_interface::program::ID,
    };

    let data = VaultTransactionCreateArgsData {
        args: VaultTransactionCreateArgs {
            vault_index,
            ephemeral_signers: 0,
            transaction_message: borsh::to_vec(&transaction_message)?,
            memo: None,
        },
    };

    Ok(Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        &data.data()?,
        accounts.to_account_metas(),
    ))
}

pub(crate) fn create_proposal_create_instruction(
    multisig_address: &Pubkey,
    proposal_pda: &Pubkey,
    creator: &Pubkey,
    rent_payer: &Pubkey,
    transaction_index: u64,
) -> eyre::Result<Instruction> {
    let accounts = MultisigCreateProposalAccounts {
        multisig: *multisig_address,
        proposal: *proposal_pda,
        creator: *creator,
        rent_payer: *rent_payer,
        system_program: solana_system_interface::program::ID,
    };

    let data = MultisigCreateProposalData {
        args: MultisigCreateProposalArgs {
            transaction_index,
            is_draft: false,
        },
    };

    Ok(Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        &data.data()?,
        accounts.to_account_metas(),
    ))
}

/// Create a vote (approve or reject) message for a proposal.
/// Pass `PROPOSAL_APPROVE_DISCRIMINATOR` for approval or `PROPOSAL_REJECT_DISCRIMINATOR` for rejection.
pub fn create_vote_proposal_message(
    multisig_address: &Pubkey,
    member_pubkey: &Pubkey,
    fee_payer_pubkey: &Pubkey,
    proposal_index: u64,
    recent_blockhash: Hash,
    discriminator: &[u8],
) -> eyre::Result<Message> {
    let (proposal_pda, _proposal_bump) = get_proposal_pda(multisig_address, proposal_index);

    let account_keys = MultisigVoteOnProposalAccounts {
        multisig: *multisig_address,
        member: *member_pubkey,
        proposal: proposal_pda,
    };

    // Build instruction data: discriminator + serialized args
    let instruction_args = MultisigVoteOnProposalArgs { memo: None };
    let mut instruction_data = Vec::new();
    instruction_data.extend_from_slice(discriminator);
    instruction_data.extend_from_slice(&borsh::to_vec(&instruction_args)?);

    let vote_instruction = Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        &instruction_data,
        account_keys.to_account_metas(),
    );

    transaction::compile(
        fee_payer_pubkey,
        &[vote_instruction],
        recent_blockhash,
        transaction::VOTE_OR_EXECUTE,
    )
}

/// Fetch proposal approvals count, parent threshold, and proposal status for a given proposal index.
pub fn get_proposal_status_and_threshold(
    multisig_address: &Pubkey,
    proposal_index: u64,
    rpc_client: &RpcClient,
) -> eyre::Result<(usize, u16, crate::squads::ProposalStatus)> {
    // Multisig threshold
    let ms = fetch_squads_multisig(rpc_client, multisig_address, "multisig")?;

    // Proposal approved count and status. These decide whether a quorum exists
    // and whether execution may proceed, so the record has to be attributable to
    // the Squads program and to this multisig - not merely decodable.
    let prop = fetch_proposal(rpc_client, multisig_address, proposal_index)?;

    Ok((prop.approved.len(), ms.threshold, prop.status))
}

/// Build a TransactionMessage for a parent multisig to execute a child's proposal.
/// This creates a single instruction that calls Squads `ExecuteTransaction` on the child multisig,
/// with `member_pubkey` set to the parent vault PDA. The resulting TransactionMessage can
/// be embedded into a parent multisig transaction using `create_transaction_and_proposal_message`.
pub fn create_child_execute_transaction_message(
    child_multisig: Pubkey,
    child_tx_index: u64,
    parent_member_pubkey: Pubkey,
    child_transaction_accounts: Vec<solana_instruction::AccountMeta>,
) -> eyre::Result<TransactionMessage> {
    // Derive child's proposal and transaction PDAs
    let (proposal_pda, _) = get_proposal_pda(&child_multisig, child_tx_index);
    let (transaction_pda, _) = get_transaction_pda(&child_multisig, child_tx_index);

    // Construct the execute instruction for the child multisig
    let accounts = MultisigExecuteTransactionAccounts {
        multisig: child_multisig,
        proposal: proposal_pda,
        transaction: transaction_pda,
        member: parent_member_pubkey,
    };

    let instruction_args = MultisigExecuteTransactionArgs { memo: None };
    let mut instruction_data = Vec::new();
    instruction_data.extend_from_slice(EXECUTE_TRANSACTION_DISCRIMINATOR);
    instruction_data.extend_from_slice(
        &borsh::to_vec(&instruction_args)
            .map_err(|e| eyre::eyre!("Failed to serialize instruction args: {}", e))?,
    );

    // Build metas excluding header accounts (those will be added by accounts struct)
    let header_set: std::collections::HashSet<Pubkey> = [
        child_multisig,
        proposal_pda,
        transaction_pda,
        parent_member_pubkey,
    ]
    .into_iter()
    .collect();

    let filtered_dynamic_accounts: Vec<solana_instruction::AccountMeta> =
        child_transaction_accounts
            .into_iter()
            .filter(|m| !header_set.contains(&m.pubkey))
            .collect();

    let all_metas = accounts.to_account_metas(filtered_dynamic_accounts);

    let ix = Instruction {
        program_id: SQUADS_MULTISIG_PROGRAM_ID,
        accounts: all_metas,
        data: instruction_data,
    };

    // Use centralized helper - parent_member_pubkey is the signer (vault PDA)
    build_squads_transaction_message(&parent_member_pubkey, &[ix], &[])
}

/// Build a TransactionMessage for a parent multisig to execute a child's config transaction.
/// Config transactions do not require extra execution metas beyond the base accounts.
pub fn create_child_execute_config_transaction_message(
    child_multisig: Pubkey,
    child_tx_index: u64,
    parent_member_pubkey: Pubkey,
) -> eyre::Result<TransactionMessage> {
    // Derive child's proposal and transaction PDAs
    let (proposal_pda, _) = get_proposal_pda(&child_multisig, child_tx_index);
    let (transaction_pda, _) = get_transaction_pda(&child_multisig, child_tx_index);

    // Build the account metas for ConfigTransactionExecute:
    // multisig (writable), member (signer), proposal (writable), transaction (readonly),
    // rent_payer (use program_id placeholder), system_program
    let account_metas = vec![
        AccountMeta::new(child_multisig, false),
        AccountMeta::new_readonly(parent_member_pubkey, true), // vault PDA as signer
        AccountMeta::new(proposal_pda, false),
        AccountMeta::new_readonly(transaction_pda, false),
        AccountMeta::new_readonly(SQUADS_MULTISIG_PROGRAM_ID, false), // rent_payer placeholder
        AccountMeta::new_readonly(solana_system_interface::program::ID, false),
    ];

    let instruction_data = CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR.to_vec();

    let ix = Instruction {
        program_id: SQUADS_MULTISIG_PROGRAM_ID,
        accounts: account_metas,
        data: instruction_data,
    };

    // Use centralized helper - parent_member_pubkey is the signer (vault PDA)
    build_squads_transaction_message(&parent_member_pubkey, &[ix], &[])
}

/// Build a TransactionMessage for a parent multisig to CREATE a child's config transaction
/// and its proposal in a single parent transaction. The parent vault PDA acts as both
/// creator and rent payer on the child. The caller must ensure the parent vault is a member
/// of the child multisig with Initiate and Vote permissions.
pub fn create_child_create_config_transaction_and_proposal_message(
    child_multisig: Pubkey,
    child_tx_index: u64,
    parent_member_pubkey: Pubkey,
    rent_payer_pubkey: Pubkey,
    actions: Vec<crate::squads::ConfigAction>,
    memo: Option<String>,
) -> eyre::Result<TransactionMessage> {
    let (transaction_pda, _) = get_transaction_pda(&child_multisig, child_tx_index);
    let (proposal_pda, _) = get_proposal_pda(&child_multisig, child_tx_index);

    let config_create_instruction = create_config_transaction_create_instruction(
        &child_multisig,
        &transaction_pda,
        &parent_member_pubkey,
        &rent_payer_pubkey,
        actions,
        memo,
    )?;
    let create_proposal_instruction = create_proposal_create_instruction(
        &child_multisig,
        &proposal_pda,
        &parent_member_pubkey,
        &rent_payer_pubkey,
        child_tx_index,
    )?;

    build_squads_transaction_message(
        &parent_member_pubkey,
        &[config_create_instruction, create_proposal_instruction],
        &[],
    )
}

pub(crate) fn create_config_transaction_create_instruction(
    multisig_address: &Pubkey,
    transaction_pda: &Pubkey,
    creator: &Pubkey,
    rent_payer: &Pubkey,
    actions: Vec<crate::squads::ConfigAction>,
    memo: Option<String>,
) -> eyre::Result<Instruction> {
    use crate::squads::{ConfigTransactionCreateArgs, ConfigTransactionCreateData};

    let accounts = vec![
        AccountMeta::new(*multisig_address, false),
        AccountMeta::new(*transaction_pda, false),
        AccountMeta::new_readonly(*creator, true),
        AccountMeta::new(*rent_payer, true),
        AccountMeta::new_readonly(solana_system_interface::program::ID, false),
    ];

    let data = ConfigTransactionCreateData {
        args: ConfigTransactionCreateArgs { actions, memo },
    };

    Ok(Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        &data.data()?,
        accounts,
    ))
}

/// Build a TransactionMessage for a parent multisig to CREATE a child's vault transaction
/// (using an already-built `TransactionMessage`) and its proposal in a single parent transaction.
/// The parent vault PDA acts as creator; the provided rent payer funds the account creations.
/// Caller must ensure the parent vault is a member of the child multisig with Initiate+Vote.
pub fn create_child_create_vault_transaction_and_proposal_message(
    child_multisig: Pubkey,
    child_tx_index: u64,
    parent_member_pubkey: Pubkey,
    rent_payer_pubkey: Pubkey,
    transaction_message: TransactionMessage,
) -> eyre::Result<TransactionMessage> {
    use crate::squads::{get_proposal_pda, get_transaction_pda};

    let (transaction_pda, _) = get_transaction_pda(&child_multisig, child_tx_index);
    let (proposal_pda, _) = get_proposal_pda(&child_multisig, child_tx_index);

    let create_transaction_instruction = create_vault_transaction_create_instruction(
        &child_multisig,
        &transaction_pda,
        &parent_member_pubkey,
        &rent_payer_pubkey,
        0,
        transaction_message,
    )?;
    let create_proposal_instruction = create_proposal_create_instruction(
        &child_multisig,
        &proposal_pda,
        &parent_member_pubkey,
        &rent_payer_pubkey,
        child_tx_index,
    )?;

    build_squads_transaction_message(
        &parent_member_pubkey,
        &[create_transaction_instruction, create_proposal_instruction],
        &[],
    )
}

/// Build a TransactionMessage for feature gate activation or revocation.
/// This creates a vault transaction that calls the feature gate program to activate/revoke a feature.
pub fn create_feature_gate_transaction_message(
    feature_id: Pubkey,
    operation: crate::commands::TransactionKind,
) -> eyre::Result<TransactionMessage> {
    use crate::feature_gate_program;

    // Build the feature gate instruction based on operation type
    // Note: feature_id IS the vault PDA, which is unallocated but exists.
    // So we use activate_feature_funded which allocates and assigns it without transfer.
    let instructions = match operation {
        crate::commands::TransactionKind::Activate => {
            feature_gate_program::activate_feature_funded(&feature_id)
        }
        crate::commands::TransactionKind::Revoke => {
            vec![feature_gate_program::revoke_pending_activation(&feature_id)]
        }
        crate::commands::TransactionKind::Rekey | crate::commands::TransactionKind::Upgrade(_) => {
            return Err(eyre::eyre!("Expected a feature gate operation"));
        }
    };

    // Use the centralized helper to build the TransactionMessage
    // The feature_id is the signer (vault PDA), so we pass it as the payer
    build_squads_transaction_message(&feature_id, &instructions, &[])
}

/// Create an execute message for any Squads multisig proposal at `proposal_index`.
pub fn create_execute_transaction_message(
    multisig_address: &Pubkey,
    member_pubkey: &Pubkey,
    fee_payer_pubkey: &Pubkey,
    proposal_index: u64,
    rpc_client: &RpcClient,
    recent_blockhash: Hash,
) -> eyre::Result<Message> {
    use crate::squads::{get_transaction_pda, get_vault_pda, MultisigExecuteTransactionAccounts};

    let (proposal_pda, _proposal_bump) = get_proposal_pda(multisig_address, proposal_index);
    let (transaction_pda, _transaction_bump) =
        get_transaction_pda(multisig_address, proposal_index);
    let _vault_pda = get_vault_pda(multisig_address, 0);

    let transaction_message =
        fetch_vault_transaction(rpc_client, multisig_address, proposal_index)?.message;

    // All accounts from the stored message are passed through to the Squads program,
    // including the parent multisig needed for vault PDA derivation during CPI.
    let execution_account_metas = transaction_message.execution_account_metas()?;

    let account_keys = MultisigExecuteTransactionAccounts {
        multisig: *multisig_address,
        proposal: proposal_pda,
        transaction: transaction_pda,
        member: *member_pubkey,
    };

    let account_metas = account_keys.to_account_metas(execution_account_metas);

    let execute_instruction = Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        EXECUTE_TRANSACTION_DISCRIMINATOR,
        account_metas,
    );

    transaction::compile(
        fee_payer_pubkey,
        &[execute_instruction],
        recent_blockhash,
        transaction::VOTE_OR_EXECUTE,
    )
}

/// Create an execute message for a Squads config transaction at `transaction_index`.
/// Config transactions do not embed vault account metas, so the base accounts are sufficient.
pub fn create_execute_config_transaction_message(
    multisig_address: &Pubkey,
    member_pubkey: &Pubkey,
    fee_payer_pubkey: &Pubkey,
    rent_payer: Option<Pubkey>,
    transaction_index: u64,
    recent_blockhash: Hash,
) -> eyre::Result<Message> {
    use crate::squads::{get_proposal_pda, get_transaction_pda};

    let (proposal_pda, _) = get_proposal_pda(multisig_address, transaction_index);
    let (transaction_pda, _) = get_transaction_pda(multisig_address, transaction_index);

    // Match SDK account layout/order: multisig (w), member (ro, signer), proposal (w),
    // transaction (ro), rent_payer?, system_program?.
    let mut account_metas = vec![
        AccountMeta::new(*multisig_address, false),
        AccountMeta::new_readonly(*member_pubkey, true),
        AccountMeta::new(proposal_pda, false),
        AccountMeta::new_readonly(transaction_pda, false),
    ];

    // Rent payer and system program follow SDK defaults.
    if let Some(rent) = rent_payer {
        account_metas.push(AccountMeta::new(rent, true));
    } else {
        account_metas.push(AccountMeta::new_readonly(SQUADS_MULTISIG_PROGRAM_ID, false));
    }

    account_metas.push(AccountMeta::new_readonly(
        solana_system_interface::program::ID,
        false,
    ));

    let execute_instruction = Instruction::new_with_bytes(
        SQUADS_MULTISIG_PROGRAM_ID,
        CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR,
        account_metas,
    );

    transaction::compile(
        fee_payer_pubkey,
        &[execute_instruction],
        recent_blockhash,
        transaction::VOTE_OR_EXECUTE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::squads::CompiledInstruction;
    use borsh::BorshDeserialize;
    use serde_json::{json, Value};
    use solana_system_interface::instruction::transfer;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Answers each request with the next scripted reply and records the methods called.
    fn scripted_rpc(replies: Vec<Value>) -> (RpcClient, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let methods = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&methods);
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let body = loop {
                    let read = stream.read(&mut chunk).unwrap();
                    assert!(read > 0, "client closed before sending a full request");
                    raw.extend_from_slice(&chunk[..read]);
                    if let Some(body) = request_body(&raw) {
                        break body;
                    }
                };
                let request: Value = serde_json::from_slice(&body).unwrap();
                let method = request["method"].as_str().unwrap().to_string();
                recorded.lock().unwrap().push(method);
                let reply = reply.to_string();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    reply.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        (create_rpc_client(&url), methods)
    }

    fn request_body(raw: &[u8]) -> Option<Vec<u8>> {
        let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        let headers = std::str::from_utf8(&raw[..header_end])
            .ok()?
            .to_ascii_lowercase();
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))?
            .trim()
            .parse()
            .ok()?;
        let body = raw.get(header_end..header_end + length)?;
        Some(body.to_vec())
    }

    fn signed_transfer() -> VersionedTransaction {
        let payer = Keypair::new();
        let instruction = transfer(&payer.pubkey(), &Pubkey::new_unique(), 1);
        let message = transaction::compile(
            &payer.pubkey(),
            &[instruction],
            Hash::default(),
            transaction::TRANSFER,
        )
        .unwrap();
        transaction::sign(message, &[&payer as &dyn Signer]).unwrap()
    }

    fn result(value: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": 1, "result": value })
    }

    #[test]
    fn only_null_allows_creation() {
        let address = Pubkey::new_unique();
        let missing = result(json!({"context":{"slot":1},"value":null}));
        let failed = json!({"jsonrpc":"2.0","id":1,
            "error":{"code":-32602,"message":"AccountNotFound"}});
        let invalid = result(json!({"context":{"slot":1},"value":{
            "lamports":1, "owner":SQUADS_MULTISIG_PROGRAM_ID.to_string(),
            "data":["!","base64"], "executable":false, "rentEpoch":0
        }}));
        let (rpc, _) = scripted_rpc(vec![missing, failed, invalid]);
        assert!(fetch_squads_multisig_if_present(&rpc, &address, "multisig")
            .unwrap()
            .is_none());
        assert!(fetch_squads_multisig_if_present(&rpc, &address, "multisig").is_err());
        let error = fetch_squads_multisig_if_present(&rpc, &address, "multisig")
            .err()
            .unwrap();
        assert!(error.to_string().contains("Cannot decode"), "{error:#}");
    }

    #[test]
    fn feature_gate_rent_rejects_zero_and_above_ceiling() {
        let (rpc, _) = scripted_rpc(vec![
            result(json!(0)),
            result(json!(953521)),
            result(json!(953520)),
        ]);
        assert!(crate::utils::feature_gate_rent(&rpc).is_err());
        assert!(crate::utils::feature_gate_rent(&rpc).is_err());
        assert_eq!(crate::utils::feature_gate_rent(&rpc).unwrap(), 953520);
    }

    #[test]
    fn preflight_requires_a_readable_balance_on_every_pending_cluster() {
        let (funded, calls) = scripted_rpc(vec![result(json!({
            "context": {"slot": 1}, "value": 50_000_000
        }))]);
        let (unknown, _) = scripted_rpc(vec![json!({
            "jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "unavailable"}
        })]);
        let networks = [unknown.url(), funded.url()];
        assert!(crate::utils::check_fee_payer_balance_on_networks(
            &Pubkey::new_unique(),
            &networks,
            0.05
        )
        .is_err());
        assert_eq!(*calls.lock().unwrap(), ["getBalance"]);
    }

    fn simulation_failed() -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {
                "code": -32002,
                "message": "Transaction simulation failed: custom program error: 0xbc4",
                "data": {
                    "err": { "InstructionError": [0, { "Custom": 3012 }] },
                    "logs": ["Program log: AnchorError: AccountNotInitialized"]
                }
            }
        })
    }

    fn confirmed() -> Value {
        result(json!({
            "context": { "slot": 100 },
            "value": [{
                "slot": 100,
                "confirmations": 1,
                "err": null,
                "status": { "Ok": null },
                "confirmationStatus": "confirmed"
            }]
        }))
    }

    #[test]
    fn confirmation_returns_execution_slot_even_when_rpc_is_ahead() {
        let tx = signed_transfer();
        let signature = tx.signatures[0].to_string();
        let mut reply = confirmed();
        reply["result"]["context"]["slot"] = json!(105);
        let (client, _) = scripted_rpc(vec![result(json!(signature)), reply]);
        assert_eq!(
            send_and_confirm_with_slot(&tx, &client).unwrap(),
            (signature, 100)
        );
    }

    #[test]
    fn confirmation_timeout_preserves_signature_for_recovery_without_resending() {
        let tx = signed_transfer();
        let signature = tx.signatures[0];
        let (client, methods) = scripted_rpc(vec![
            result(json!(signature.to_string())),
            result(json!({"context": {"slot": 99}, "value": [null]})),
            confirmed(),
        ]);

        let error = send_and_confirm_with_timeout(&tx, &client, Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&signature.to_string()), "{error}");
        assert!(error.contains("It may still land"), "{error}");
        assert!(error.contains("before retrying"), "{error}");

        // The operator can resolve the original signature after the timeout.
        assert_eq!(
            client.get_signature_status(&signature).unwrap(),
            Some(Ok(()))
        );
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "sendTransaction",
                "getSignatureStatuses",
                "getSignatureStatuses"
            ]
        );
    }

    #[test]
    fn simulation_failure_is_retried_until_the_node_catches_up() {
        let transaction = signed_transfer();
        let signature = transaction.signatures[0].to_string();
        let (client, methods) = scripted_rpc(vec![
            simulation_failed(),
            simulation_failed(),
            result(json!(signature)),
            confirmed(),
        ]);

        let sent = send_and_confirm_transaction(&transaction, &client).unwrap();

        assert_eq!(sent, signature);
        assert_eq!(
            *methods.lock().unwrap(),
            [
                "sendTransaction",
                "sendTransaction",
                "sendTransaction",
                "getSignatureStatuses"
            ]
        );
    }

    #[test]
    fn simulation_failure_that_persists_is_reported() {
        let replies = vec![simulation_failed(); MAX_PREFLIGHT_RETRIES + 2];
        let (client, methods) = scripted_rpc(replies);

        let err = send_and_confirm_transaction(&signed_transfer(), &client)
            .unwrap_err()
            .to_string();

        assert!(err.contains("-32002"), "got: {err}");
        assert_eq!(methods.lock().unwrap().len(), MAX_PREFLIGHT_RETRIES + 1);
    }

    #[test]
    fn other_send_errors_are_not_retried() {
        let rejected = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "error": { "code": -32602, "message": "Invalid params" }
        });
        let (client, methods) = scripted_rpc(vec![rejected.clone(), rejected]);

        let err = send_and_confirm_transaction(&signed_transfer(), &client)
            .unwrap_err()
            .to_string();

        assert!(err.contains("-32602"), "got: {err}");
        assert_eq!(methods.lock().unwrap().len(), 1);
    }

    fn create_test_transaction_message() -> TransactionMessage {
        use crate::feature_gate_program::activate_feature_funded;

        // Create feature activation instructions for a test feature (account already funded)
        let feature_id = Pubkey::new_unique();
        let instructions = activate_feature_funded(&feature_id);

        // Build account keys list for the message
        let mut account_keys = vec![
            feature_id,                           // 0: Feature account (signer, writable)
            solana_system_interface::program::ID, // 1: System program
            crate::feature_gate_program::FEATURE_GATE_PROGRAM_ID, // 2: Feature gate program
        ];

        // Compile instructions into MultisigCompiledInstructions
        let mut compiled_instructions = Vec::new();

        for instruction in instructions {
            // Find program_id index in account_keys
            let program_id_index = account_keys
                .iter()
                .position(|key| *key == instruction.program_id)
                .unwrap_or_else(|| {
                    account_keys.push(instruction.program_id);
                    account_keys.len() - 1
                }) as u8;

            // Map account pubkeys to indices
            let account_indexes: Vec<u8> = instruction
                .accounts
                .iter()
                .map(|account_meta| {
                    account_keys
                        .iter()
                        .position(|key| *key == account_meta.pubkey)
                        .unwrap_or_else(|| {
                            account_keys.push(account_meta.pubkey);
                            account_keys.len() - 1
                        }) as u8
                })
                .collect();

            compiled_instructions.push(CompiledInstruction {
                program_id_index,
                account_indexes: SmallVec::from(account_indexes),
                data: SmallVec::from(instruction.data),
            });
        }

        TransactionMessage {
            num_signers: 1,              // feature_id is the signer
            num_writable_signers: 1,     // feature_id is writable signer
            num_writable_non_signers: 0, // no writable non-signers
            account_keys: SmallVec::from(account_keys),
            instructions: SmallVec::from(compiled_instructions),
            address_table_lookups: SmallVec::from(vec![]),
        }
    }

    #[test]
    fn test_create_transaction_data_serialization() {
        let transaction_message = create_test_transaction_message();

        let transaction_message_bytes = borsh::to_vec(&transaction_message).unwrap();
        let create_transaction_data = VaultTransactionCreateArgsData {
            args: VaultTransactionCreateArgs {
                vault_index: 0,
                ephemeral_signers: 0,
                transaction_message: transaction_message_bytes,
                memo: None,
            },
        };

        // Serialize the data
        let serialized_data = create_transaction_data.data().unwrap();

        // Check that it starts with the correct discriminator
        assert_eq!(
            &serialized_data[0..8],
            crate::squads::CREATE_TRANSACTION_DISCRIMINATOR
        );

        // Test deserialization of the args portion
        let args_data = &serialized_data[8..];
        let deserialized_args = VaultTransactionCreateArgs::try_from_slice(args_data).unwrap();

        assert_eq!(deserialized_args.vault_index, 0);
        assert_eq!(deserialized_args.ephemeral_signers, 0);
        assert_eq!(deserialized_args.memo, None);

        // Deserialize the transaction message bytes and verify
        let deserialized_transaction_message =
            TransactionMessage::try_from_slice(&deserialized_args.transaction_message).unwrap();
        assert_eq!(
            deserialized_transaction_message.num_signers,
            transaction_message.num_signers
        );
        assert_eq!(
            deserialized_transaction_message.account_keys.len(),
            transaction_message.account_keys.len()
        );
    }

    #[test]
    fn test_create_proposal_data_serialization() {
        let create_proposal_data = MultisigCreateProposalData {
            args: MultisigCreateProposalArgs {
                transaction_index: 1,
                is_draft: false,
            },
        };

        // Serialize the data
        let serialized_data = create_proposal_data.data().unwrap();

        // Check that it starts with the correct discriminator
        assert_eq!(
            &serialized_data[0..8],
            crate::squads::CREATE_PROPOSAL_DISCRIMINATOR
        );

        // Test deserialization of the args portion
        let args_data = &serialized_data[8..];
        let deserialized_args = MultisigCreateProposalArgs::try_from_slice(args_data).unwrap();

        assert_eq!(deserialized_args.transaction_index, 1);
        assert!(!deserialized_args.is_draft);
    }

    #[test]
    fn test_vault_transaction_message_serialization() {
        let transaction_message = create_test_transaction_message();

        // Test serialization and deserialization
        let serialized = borsh::to_vec(&transaction_message).unwrap();
        let deserialized = TransactionMessage::try_from_slice(&serialized).unwrap();

        assert_eq!(deserialized.num_signers, transaction_message.num_signers);
        assert_eq!(
            deserialized.num_writable_signers,
            transaction_message.num_writable_signers
        );
        assert_eq!(
            deserialized.num_writable_non_signers,
            transaction_message.num_writable_non_signers
        );
        assert_eq!(deserialized.account_keys, transaction_message.account_keys);
        assert_eq!(
            deserialized.instructions.len(),
            transaction_message.instructions.len()
        );
        assert_eq!(
            deserialized.instructions[0].program_id_index,
            transaction_message.instructions[0].program_id_index
        );
        assert_eq!(
            deserialized.instructions[0].account_indexes,
            transaction_message.instructions[0].account_indexes
        );
        assert_eq!(
            deserialized.instructions[0].data,
            transaction_message.instructions[0].data
        );
    }

    #[test]
    fn test_pda_derivation() {
        let multisig_address = Pubkey::new_unique(); // Generate random key
        let transaction_index = 1u64;

        // Test transaction PDA derivation
        let (transaction_pda, _) = get_transaction_pda(&multisig_address, transaction_index);

        // Test proposal PDA derivation
        let (proposal_pda, _) = get_proposal_pda(&multisig_address, transaction_index);

        // PDAs should be different
        assert_ne!(transaction_pda, proposal_pda);

        // Same inputs should produce same PDAs
        let (transaction_pda2, _) = get_transaction_pda(&multisig_address, transaction_index);
        let (proposal_pda2, _) = get_proposal_pda(&multisig_address, transaction_index);
        assert_eq!(transaction_pda, transaction_pda2);
        assert_eq!(proposal_pda, proposal_pda2);
    }

    #[test]
    fn test_account_metas_generation() {
        let multisig = Pubkey::new_unique();
        let transaction = Pubkey::new_unique();
        let proposal = Pubkey::new_unique();
        let creator = Pubkey::new_unique();
        let rent_payer = Pubkey::new_unique();

        // Test MultisigCreateTransaction account metas
        let create_transaction_accounts = MultisigCreateTransaction {
            multisig,
            transaction,
            creator,
            rent_payer,
            system_program: solana_system_interface::program::ID,
        };

        let tx_metas = create_transaction_accounts.to_account_metas();
        assert_eq!(tx_metas.len(), 5);
        assert_eq!(tx_metas[0].pubkey, multisig);
        assert_eq!(tx_metas[1].pubkey, transaction);
        assert_eq!(tx_metas[2].pubkey, creator);
        assert_eq!(tx_metas[3].pubkey, rent_payer);
        assert_eq!(tx_metas[4].pubkey, solana_system_interface::program::ID);

        // Test MultisigCreateProposal account metas
        let create_proposal_accounts = MultisigCreateProposalAccounts {
            multisig,
            proposal,
            creator,
            rent_payer,
            system_program: solana_system_interface::program::ID,
        };

        let proposal_metas = create_proposal_accounts.to_account_metas();
        assert_eq!(proposal_metas.len(), 5);
        assert_eq!(proposal_metas[0].pubkey, multisig);
        assert_eq!(proposal_metas[1].pubkey, proposal);
        assert_eq!(proposal_metas[2].pubkey, creator);
        assert_eq!(proposal_metas[3].pubkey, rent_payer);
        assert_eq!(
            proposal_metas[4].pubkey,
            solana_system_interface::program::ID
        );
    }

    #[test]
    fn test_build_squads_transaction_message_is_stable_and_upgrades_permissions() {
        let writable_signer_a = Pubkey::new_unique();
        let writable_signer_b = Pubkey::new_unique();
        let readonly_signer = Pubkey::new_unique();
        let writable_non_signer = Pubkey::new_unique();
        let readonly_non_signer = Pubkey::new_unique();
        let program_a = Pubkey::new_unique();
        let program_b = Pubkey::new_unique();

        let instructions = vec![
            Instruction {
                program_id: program_a,
                accounts: vec![
                    AccountMeta::new_readonly(writable_signer_a, true),
                    AccountMeta::new(writable_non_signer, false),
                    AccountMeta::new_readonly(readonly_non_signer, false),
                ],
                data: vec![1],
            },
            Instruction {
                program_id: program_b,
                accounts: vec![
                    AccountMeta::new(writable_signer_b, true),
                    AccountMeta::new(writable_signer_a, true),
                    AccountMeta::new_readonly(readonly_signer, true),
                    AccountMeta::new_readonly(writable_non_signer, false),
                ],
                data: vec![2],
            },
        ];

        let message =
            build_squads_transaction_message(&writable_signer_a, &instructions, &[]).unwrap();

        let account_keys: Vec<Pubkey> = message.account_keys.iter().copied().collect();

        // The payer is the required fee-payer/signer and must come first.
        assert_eq!(account_keys[0], writable_signer_a);

        // Header counts reflect the four account classes.
        assert_eq!(message.num_signers, 3);
        assert_eq!(message.num_writable_signers, 2);
        assert_eq!(message.num_writable_non_signers, 1);

        // Every account appears exactly once (writable_signer_a and writable_non_signer
        // are referenced by both instructions but deduplicated).
        let mut unique = account_keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), account_keys.len());
        assert_eq!(account_keys.len(), 7);

        // Each instruction's compiled indices resolve back to the original program and accounts.
        let resolve = |index: u8| account_keys[index as usize];
        for (compiled, original) in message.instructions.iter().zip(instructions.iter()) {
            assert_eq!(resolve(compiled.program_id_index), original.program_id);
            let resolved: Vec<Pubkey> = compiled
                .account_indexes
                .iter()
                .copied()
                .map(resolve)
                .collect();
            let expected: Vec<Pubkey> = original.accounts.iter().map(|meta| meta.pubkey).collect();
            assert_eq!(resolved, expected);
        }

        // Permissions are upgraded across instructions: writable_signer_a is a readonly
        // signer in instruction 0 but writable in instruction 1, so it lands among the
        // writable signers (the first `num_writable_signers` keys).
        let writable_signer_slice = &account_keys[..usize::from(message.num_writable_signers)];
        assert!(writable_signer_slice.contains(&writable_signer_a));
        assert!(writable_signer_slice.contains(&writable_signer_b));
    }

    #[test]
    fn test_create_transaction_and_proposal_message() {
        let multisig_address = Pubkey::new_unique();
        let fee_payer_pubkey = Pubkey::new_unique();
        let contributor_pubkey = Pubkey::new_unique();
        let recent_blockhash = Hash::default(); // Use default hash for testing

        let transaction_message = create_test_transaction_message();
        let transaction_index = 1u64;
        let vault_index = 0u8;

        // Test message creation
        let result = create_transaction_and_proposal_message(
            &fee_payer_pubkey,
            &contributor_pubkey,
            &multisig_address,
            transaction_index,
            vault_index,
            transaction_message,
            recent_blockhash,
        );

        assert!(result.is_ok());
        let (message, transaction_pda, proposal_pda) = result.unwrap();

        // Verify PDAs are derived correctly
        let expected_transaction_pda = get_transaction_pda(&multisig_address, transaction_index).0;
        let expected_proposal_pda = get_proposal_pda(&multisig_address, transaction_index).0;
        assert_eq!(transaction_pda, expected_transaction_pda);
        assert_eq!(proposal_pda, expected_proposal_pda);

        // The budget is in the v1 header. Only the two Squads instructions remain.
        assert_eq!(message.instructions.len(), 2);
        assert_eq!(message.config.priority_fee, Some(1_500));
        assert_eq!(message.config.compute_unit_limit, Some(300_000));
        assert_eq!(message.lifetime_specifier, recent_blockhash);
        for ix in &message.instructions {
            assert_eq!(
                message.account_keys[ix.program_id_index as usize],
                SQUADS_MULTISIG_PROGRAM_ID
            );
        }

        // Verify the fee payer is set correctly
        assert_eq!(message.account_keys[0], fee_payer_pubkey);

        // Verify PDAs are not the same
        assert_ne!(transaction_pda, proposal_pda);
    }

    #[test]
    fn test_feature_activation_instructions_compilation() {
        let transaction_message = create_test_transaction_message();

        // Verify we have 2 compiled instructions (allocate, assign) for funded feature activation
        assert_eq!(transaction_message.instructions.len(), 2);

        // Verify account structure (3 accounts: feature, system program, feature gate program)
        assert!(transaction_message.account_keys.len() >= 3);

        // Verify signer counts (feature account is the only signer and is writable)
        assert_eq!(transaction_message.num_signers, 1);
        assert_eq!(transaction_message.num_writable_signers, 1);
        assert_eq!(transaction_message.num_writable_non_signers, 0);

        // First account is the feature account (writable signer)
        // System program and Feature Gate program should be in the account list
        let has_system_program = transaction_message
            .account_keys
            .contains(&solana_system_interface::program::ID);
        let has_feature_gate_program = transaction_message
            .account_keys
            .contains(&crate::feature_gate_program::FEATURE_GATE_PROGRAM_ID);

        assert!(
            has_system_program,
            "Transaction should include system program"
        );
        assert!(
            has_feature_gate_program,
            "Transaction should include feature gate program"
        );

        // Verify all instructions have valid program_id_index and account_indexes
        for (i, instruction) in transaction_message.instructions.iter().enumerate() {
            assert!(
                (instruction.program_id_index as usize) < transaction_message.account_keys.len(),
                "Instruction {} has invalid program_id_index",
                i
            );

            for (j, &account_index) in instruction.account_indexes.iter().enumerate() {
                assert!(
                    (account_index as usize) < transaction_message.account_keys.len(),
                    "Instruction {} account {} has invalid index",
                    i,
                    j
                );
            }

            // Each instruction should have some data
            assert!(
                !instruction.data.is_empty(),
                "Instruction {} should have data",
                i
            );
        }
    }
}
