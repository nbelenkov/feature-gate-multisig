//! Non-interactive proposal subcommands: `propose`, `approve`, `reject`,
//! `execute`. Thin argument-resolution wrappers over the same flow functions
//! the interactive menu uses, so signers can act from a runbook one-liner.

use super::child::{self, ChildSummary};
use super::upgrade::{Upgrade, UpgradeRequest};
use crate::commands::transaction_generation::{
    approve_as_member, approve_proposal, approve_proposal_with_digest,
    build_config_actions_for_kind, confirm_action, create_vault_proposal,
    create_vault_proposal_with_digest, execute_proposal, execute_proposal_with_upgrade,
    execute_vault_as_member, reject_proposal, rekey_multisig, TransactionKind,
};
use crate::output::Output;
use crate::provision::{create_rpc_client, fetch_squads_multisig};
use crate::squads::{
    deserialize_squads_account, get_transaction_pda, get_vault_pda, ConfigTransaction, Member,
    ProposalStatus, VaultTransaction, VaultTransactionMessage,
    CONFIG_TRANSACTION_ACCOUNT_DISCRIMINATOR, SQUADS_MULTISIG_PROGRAM_ID,
    VAULT_TRANSACTION_ACCOUNT_DISCRIMINATOR,
};
use crate::utils::{
    choose_network_from_config, is_assume_yes, is_e2e_test_mode, prompt_for_fee_payer_path,
    prompt_for_pubkey, save_config, Config,
};
use eyre::Result;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use std::str::FromStr;

/// Which proposal action a subcommand performs.
#[derive(Debug, Clone, Copy)]
pub enum ProposalCommand {
    Propose,
    Approve,
    Reject,
    Execute,
}

/// Resolved inputs shared by every proposal subcommand.
pub struct ProposalCommandArgs {
    pub multisig: Pubkey,
    pub kind: TransactionKind,
    /// Voting key flag; falls back to the config default, then to a prompt.
    pub voting_key: Option<Pubkey>,
    /// Fee payer keypair path flag; falls back to the config default, then to a prompt.
    pub keypair: Option<String>,
    /// Proposal index (required for approve/reject/execute; unused for propose).
    pub index: Option<u64>,
}

pub fn proposal_command(
    config: &Config,
    command: ProposalCommand,
    args: ProposalCommandArgs,
) -> Result<()> {
    run_proposal(
        config,
        command,
        args.multisig,
        Some(Intent::Feature(args.kind)),
        args.voting_key,
        args.keypair,
        args.index,
    )
}

pub(crate) enum Intent {
    Feature(TransactionKind),
    Upgrade(UpgradeRequest),
}

// The interactive picker has no transaction kind to supply for a rejection
// of an unsupported action. Never invent a feature action for that case.
pub(crate) fn run_proposal(
    config: &Config,
    command: ProposalCommand,
    multisig: Pubkey,
    intent: Option<Intent>,
    voting_key: Option<Pubkey>,
    keypair: Option<String>,
    index: Option<u64>,
) -> Result<()> {
    // Resolve the acting network once (persistence uses the original `config`;
    // dispatch uses a single-network clone so downstream never re-prompts).
    let rpc_url = choose_network_from_config(config)?;
    let voting_key = resolve_voting_key(config, voting_key)?;
    let fee_payer_path = match keypair {
        Some(path) => path,
        None => prompt_for_fee_payer_path(config)?,
    };
    let dispatch_config = Config {
        networks: vec![rpc_url.clone()],
        ..config.clone()
    };
    let config = &dispatch_config;

    // Solana has no chain id, so a signed vote is bound to a cluster only by the
    // blockhash the endpoint hands out - and this tool reuses one create_key
    // everywhere, making the multisig, proposal and transaction PDAs identical on
    // every network. Establish the cluster before signing so a rehearsal cannot
    // be forwarded to mainnet as a real governance action.
    let rpc = create_rpc_client(&rpc_url);
    let (mainnet, verified) = crate::verification::resolve_cluster(&rpc, &rpc_url)?;
    if !verified {
        Output::warning("Could not confirm which cluster this endpoint serves; the signature below is not bound to the network you selected.");
    }
    let (requested, request) = match intent {
        Some(Intent::Upgrade(request)) => {
            eyre::ensure!(
                !is_assume_yes(),
                "Program upgrades require explicit confirmation"
            );
            eyre::ensure!(verified, "Cannot verify the cluster for this upgrade");
            (None, Some(request))
        }
        Some(Intent::Feature(TransactionKind::Upgrade(_))) => {
            return Err(eyre::eyre!("Use the upgrade verification flow"))
        }
        Some(Intent::Feature(kind)) => (Some(kind), None),
        None => (None, None),
    };

    let sha256 = request.as_ref().and_then(|r| r.sha256.as_deref());
    if matches!(command, ProposalCommand::Propose) {
        let kind = if let Some(request) = &request {
            let target = Upgrade {
                program: request.program,
                buffer: request
                    .buffer
                    .ok_or_else(|| eyre::eyre!("An upgrade proposal requires --buffer"))?,
            };
            Output::header("Propose program upgrade");
            Output::field("Network", &rpc_url);
            request.confirm(&rpc, mainnet, multisig, target, false)?;
            TransactionKind::Upgrade(target)
        } else {
            requested.ok_or_else(|| eyre::eyre!("Choose a transaction kind to propose."))?
        };
        return match kind {
            TransactionKind::Rekey => rekey_multisig(config, multisig, voting_key, fee_payer_path),
            TransactionKind::Activate | TransactionKind::Revoke => {
                create_vault_proposal(config, multisig, voting_key, fee_payer_path, kind)
            }
            TransactionKind::Upgrade(_) => create_vault_proposal_with_digest(
                config,
                multisig,
                voting_key,
                fee_payer_path,
                kind,
                sha256,
            ),
        };
    }

    let index = index.ok_or_else(|| {
        eyre::eyre!("--index is required: the proposal index to act on (see `show`)")
    })?;
    let on_chain = describe_transaction(&rpc, &multisig, index);
    on_chain.check_action(command, index)?;
    let kind = on_chain.transaction_kind();
    if request.is_some() && !matches!(kind, Some(TransactionKind::Upgrade(_))) {
        return Err(eyre::eyre!(
            "Proposal #{index} is not a verified program upgrade"
        ));
    }
    if kind.is_none() && requested.is_some() {
        Output::warning("The target has no verified feature type. The supplied --kind cannot identify it. Check the rejection target and index.");
    }
    if request.is_none() && kind.is_some() && kind != requested {
        return Err(eyre::eyre!(
            "Proposal #{index} is {} on-chain, but you specified {}. Refusing to act on a different transaction than intended.",
            on_chain.description(), requested.map_or("an unsupported action", |k| k.label())
        ));
    }
    let ms = ensure_actionable(&rpc, &multisig, index, command, on_chain)?;
    disclose_pending_action(&multisig, index, command, on_chain, &rpc_url);
    let verified = if let (Some(request), Some(TransactionKind::Upgrade(target))) = (&request, kind)
    {
        let authority = match on_chain {
            ProposalKind::ChildAction(child) => {
                super::upgrade::warn_about_multisig(multisig, &ms);
                child.multisig
            }
            _ => multisig,
        };
        request.confirm(
            &rpc,
            mainnet,
            authority,
            target,
            on_chain.is_rejection(command),
        )?
    } else {
        None
    };
    if let ProposalKind::ChildAction(child) = on_chain {
        if request.is_none()
            && !confirm_action(
                &format!("{command:?} parent proposal #{index} for this child action?"),
                false,
            )
        {
            return Err(eyre::eyre!("Child action requires explicit confirmation."));
        }
        // The outer transaction is always a vault action, including a vote
        // against an unsupported child proposal or a rekey.
        if matches!(command, ProposalCommand::Approve | ProposalCommand::Execute) {
            let signer = crate::utils::load_signer(&fee_payer_path, "fee payer")?;
            if matches!(command, ProposalCommand::Approve) {
                return approve_as_member(&rpc, multisig, voting_key, signer.as_ref(), index);
            }
            return execute_vault_as_member(
                &rpc,
                multisig,
                voting_key,
                signer.as_ref(),
                index,
                verified.map(|upgrade| (upgrade, child.operation)),
            );
        }
    } else if kind.is_none() && !confirm_action("Reject this unsupported proposal?", false) {
        return Err(eyre::eyre!(
            "Rejecting an unsupported proposal requires explicit confirmation."
        ));
    }

    match (command, kind) {
        (ProposalCommand::Reject, kind) => {
            reject_proposal(config, multisig, voting_key, fee_payer_path, index, kind)
        }
        (ProposalCommand::Approve, Some(kind @ TransactionKind::Upgrade(_))) => {
            approve_proposal_with_digest(
                config,
                multisig,
                voting_key,
                fee_payer_path,
                index,
                kind,
                sha256,
            )
        }
        (ProposalCommand::Execute, Some(kind @ TransactionKind::Upgrade(_))) => {
            execute_proposal_with_upgrade(
                config,
                multisig,
                voting_key,
                fee_payer_path,
                index,
                kind,
                verified,
            )
        }
        (ProposalCommand::Approve, Some(kind)) => {
            approve_proposal(config, multisig, voting_key, fee_payer_path, index, kind)
        }
        (ProposalCommand::Execute, Some(kind)) => {
            execute_proposal(config, multisig, voting_key, fee_payer_path, index, kind)
        }
        _ => Err(unverifiable_proposal_error(index)),
    }
}

/// The error for a proposal whose transaction account could not be
/// authenticated. Shared with the interactive picker so both entry points refuse
/// it for the same stated reason.
pub(crate) fn unverifiable_proposal_error(index: u64) -> eyre::Report {
    eyre::eyre!(
        "Proposal #{index} could not be verified: its transaction account could not be read, \
         or does not match the expected Squads account. \
         Refusing to act on it. If the endpoint is unreliable, retry; if it persists, read the \
         multisig from a different RPC endpoint before acting."
    )
}

fn ensure_actionable(
    rpc_client: &RpcClient,
    multisig: &Pubkey,
    index: u64,
    command: ProposalCommand,
    kind: ProposalKind,
) -> Result<crate::squads::Multisig> {
    let proposal = crate::provision::fetch_proposal(rpc_client, multisig, index)?;
    let ms = fetch_squads_multisig(rpc_client, multisig, "multisig")?;
    let stale_index = ms.stale_transaction_index;

    if crate::commands::interactive::is_actionable(
        command,
        &proposal.status,
        kind,
        index,
        stale_index,
    ) {
        return Ok(ms);
    }

    let action = match command {
        ProposalCommand::Approve => "approved",
        ProposalCommand::Reject => "rejected",
        ProposalCommand::Execute => "executed",
        ProposalCommand::Propose => return Ok(ms),
    };
    let status = proposal_status_label(&proposal.status);
    let stale_note = if index <= stale_index {
        format!(
            " It is also stale: a later config change moved the multisig's stale index to {stale_index}."
        )
    } else {
        String::new()
    };
    Err(eyre::eyre!(
        "Proposal #{index} is {status} and cannot be {action}.{stale_note} Run `show {multisig}` \
         to see which proposals are still open."
    ))
}

/// Print what is about to be signed, before signing. A statement rather than
/// a prompt, so `--yes` cannot silence it.
fn disclose_pending_action(
    multisig: &Pubkey,
    index: u64,
    command: ProposalCommand,
    kind: ProposalKind,
    rpc_url: &str,
) {
    let verb = match command {
        ProposalCommand::Approve => "APPROVE",
        ProposalCommand::Reject => "REJECT",
        ProposalCommand::Execute => "EXECUTE",
        ProposalCommand::Propose => return,
    };
    Output::header(&format!("About to {verb} proposal #{index}"));
    Output::field("On-chain action", &kind.description());
    let target = match kind {
        ProposalKind::ChildAction(child) => {
            Output::field("Parent multisig", &multisig.to_string());
            Output::field("Child multisig", &child.multisig.to_string());
            child.multisig
        }
        _ => {
            Output::field("Multisig", &multisig.to_string());
            *multisig
        }
    };
    if matches!(
        kind.transaction_kind(),
        Some(TransactionKind::Activate | TransactionKind::Revoke)
    ) {
        Output::field("Feature Gate ID", &get_vault_pda(&target, 0).0.to_string());
    }
    Output::field(
        "Network",
        &format!(
            "{} ({})",
            crate::utils::get_network_display(rpc_url),
            rpc_url
        ),
    );
}

/// Resolve the voting key: explicit flag, then the config default, then a prompt.
/// A key obtained interactively is offered to be saved, since a signer's identity
/// is stable across the many feature gate multisigs they act on.
fn resolve_voting_key(config: &Config, flag: Option<Pubkey>) -> Result<Pubkey> {
    if let Some(key) = flag {
        return Ok(key);
    }
    if let Some(saved) = &config.voting_key {
        let key = Pubkey::from_str(saved)
            .map_err(|_| eyre::eyre!("Saved voting key in config is invalid: {}", saved))?;
        Output::info(&format!("Using saved voting key: {key}"));
        return Ok(key);
    }

    let key = prompt_for_pubkey("Enter the voting key (EOA or parent multisig):")?;
    if !is_e2e_test_mode()
        && !is_assume_yes()
        && inquire::Confirm::new("Save as default voting key for future commands?")
            .with_default(true)
            .prompt()
            .unwrap_or(false)
    {
        // Save against the on-disk config: `--network` has already narrowed
        // this one, so saving it would drop the other networks.
        let mut updated = crate::utils::load_config().unwrap_or_else(|_| config.clone());
        updated.voting_key = Some(key.to_string());
        save_config(&updated)?;
        Output::success("Voting key saved to config.");
    }
    Ok(key)
}

/// What a proposal's companion transaction does, classified from its on-chain
/// shape. A parent vault can also wrap one action on a child multisig.
#[derive(Clone, Copy)]
pub(crate) enum ProposalKind {
    Activate,
    Revoke,
    Rekey,
    Upgrade(Upgrade),
    /// A config transaction that is not the canonical rekey. It can still add or
    /// remove members and move the threshold, so it must never share a label
    /// with a direct feature action.
    ConfigChange,
    ChildAction(ChildSummary),
    Other,
    Unknown,
}

impl ProposalKind {
    pub(super) fn is_rejection(self, command: ProposalCommand) -> bool {
        matches!(command, ProposalCommand::Reject)
            || matches!(self, Self::ChildAction(child) if matches!(child.operation, super::ProposalAction::Reject))
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            ProposalKind::Upgrade(_) => "Program upgrade",
            ProposalKind::Activate => "Activate feature gate",
            ProposalKind::Revoke => "Revoke feature gate",
            ProposalKind::Rekey => "Rekey - PERMANENTLY DISABLES VOTING",
            ProposalKind::ConfigChange => "Config change - ALTERS MEMBERS/THRESHOLD",
            ProposalKind::ChildAction(_) => "Child multisig action",
            ProposalKind::Other => "Vault transaction",
            ProposalKind::Unknown => "Unknown",
        }
    }

    pub(crate) fn description(self) -> String {
        match self {
            Self::Upgrade(target) => {
                format!("Upgrade {} from buffer {}", target.program, target.buffer)
            }
            Self::ChildAction(child) => format!(
                "{:?} {} on child {} #{}",
                child.operation,
                match child.kind {
                    Some(TransactionKind::Upgrade(target)) =>
                        format!("upgrade {} from buffer {}", target.program, target.buffer),
                    Some(TransactionKind::Activate) => "activation".to_owned(),
                    Some(TransactionKind::Revoke) => "revocation".to_owned(),
                    Some(TransactionKind::Rekey) =>
                        "rekey (permanently disables voting)".to_owned(),
                    None => "unsupported proposal".to_owned(),
                },
                child.multisig,
                child.index
            ),
            Self::Other | Self::ConfigChange => {
                format!("{} (unsupported, reject only)", self.label())
            }
            _ => self.label().to_owned(),
        }
    }

    pub(crate) fn transaction_kind(self) -> Option<TransactionKind> {
        match self {
            ProposalKind::Upgrade(target) => Some(TransactionKind::Upgrade(target)),
            ProposalKind::Activate => Some(TransactionKind::Activate),
            ProposalKind::Revoke => Some(TransactionKind::Revoke),
            ProposalKind::Rekey => Some(TransactionKind::Rekey),
            ProposalKind::ChildAction(child) => child.kind,
            ProposalKind::ConfigChange | ProposalKind::Other | ProposalKind::Unknown => None,
        }
    }

    /// A verified rejection vote may itself be approved and executed. Its
    /// unsupported target can only be rejected, never approved or executed.
    pub(super) fn check_action(self, command: ProposalCommand, index: u64) -> Result<()> {
        match self {
            Self::Unknown => Err(unverifiable_proposal_error(index)),
            Self::Other | Self::ConfigChange if !matches!(command, ProposalCommand::Reject) =>
                Err(eyre::eyre!("Proposal #{index} ({}) is not verified as a supported action. Only rejection is available.", self.label())),
            _ => Ok(()),
        }
    }

    /// The transaction's identity could not be authenticated.
    pub(crate) fn is_unverifiable(self) -> bool {
        match self {
            ProposalKind::Unknown => true,
            ProposalKind::Activate
            | ProposalKind::Upgrade(_)
            | ProposalKind::Revoke
            | ProposalKind::Rekey
            | ProposalKind::ConfigChange
            | ProposalKind::ChildAction(_)
            | ProposalKind::Other => false,
        }
    }

    /// True when the on-chain account is a config transaction, whatever kind the
    /// caller named. Parent vaults wrapping a child rekey remain vaults.
    pub(crate) fn is_config_transaction(self) -> bool {
        match self {
            ProposalKind::Rekey | ProposalKind::ConfigChange => true,
            ProposalKind::Activate
            | ProposalKind::Upgrade(_)
            | ProposalKind::Revoke
            | ProposalKind::ChildAction(_)
            | ProposalKind::Other
            | ProposalKind::Unknown => false,
        }
    }
}

pub(crate) fn describe_transaction(
    rpc_client: &RpcClient,
    multisig: &Pubkey,
    index: u64,
) -> ProposalKind {
    describe(rpc_client, multisig, index, true)
}

/// Only the outer transaction may contain Squads instructions.
pub(super) fn describe_direct_transaction(
    rpc: &RpcClient,
    multisig: &Pubkey,
    index: u64,
) -> ProposalKind {
    describe(rpc, multisig, index, false)
}

fn describe(
    rpc_client: &RpcClient,
    multisig: &Pubkey,
    index: u64,
    allow_child: bool,
) -> ProposalKind {
    let (transaction_pda, _) = get_transaction_pda(multisig, index);
    let Ok(account) = rpc_client.get_account(&transaction_pda) else {
        return ProposalKind::Unknown;
    };
    // Every kind below becomes the reassuring label a signer approves on, so it
    // has to describe an account the Squads program actually owns - not merely
    // bytes that happen to decode. Decoding alone is not authentication.
    if account.owner != SQUADS_MULTISIG_PROGRAM_ID {
        return ProposalKind::Unknown;
    }

    if let Ok(config_tx) = deserialize_squads_account::<ConfigTransaction>(
        &account.data,
        CONFIG_TRANSACTION_ACCOUNT_DISCRIMINATOR,
        "config transaction",
    ) {
        // A decoded body must also claim the multisig and index that were asked
        // for; otherwise a transaction from elsewhere could be classified as
        // though it belonged to this proposal.
        if config_tx.multisig != *multisig || config_tx.index != index {
            return ProposalKind::Unknown;
        }
        // Classify a config transaction as Rekey only when its actions are the
        // canonical brick set, not merely because it is a config transaction.
        // A config change that adds a member or lowers the threshold must not
        // wear the benign "Rekey" label. Compared against the current members,
        // which equal the rekey's targets until it executes.
        //
        // Fail closed when they can't be read: `build_config_actions_for_kind`
        // emits exactly [AddMember(default), ChangeThreshold(1)] for an empty
        // member list, which is byte-identical to a pure threshold weakening, so
        // a defaulted baseline would certify that attack as a benign "Rekey".
        let Ok(current) = fetch_squads_multisig(rpc_client, multisig, "multisig") else {
            return ProposalKind::Unknown;
        };
        return if is_canonical_rekey(&config_tx.actions, &current.members) {
            ProposalKind::Rekey
        } else {
            ProposalKind::ConfigChange
        };
    }

    let Ok(vault_tx) = deserialize_squads_account::<VaultTransaction>(
        &account.data,
        VAULT_TRANSACTION_ACCOUNT_DISCRIMINATOR,
        "vault transaction",
    ) else {
        return ProposalKind::Unknown;
    };
    // `classify_vault_message` binds the message to vault 0's feature gate, so a
    // transaction that spends from a different vault must not be matched against
    // it either.
    if vault_tx.multisig != *multisig || vault_tx.index != index || vault_tx.vault_index != 0 {
        return ProposalKind::Unknown;
    }

    if !vault_tx.ephemeral_signer_bumps.is_empty()
        || !vault_tx.message.address_table_lookups.is_empty()
    {
        return ProposalKind::Other;
    }
    if allow_child
        && vault_tx
            .message
            .account_keys
            .contains(&SQUADS_MULTISIG_PROGRAM_ID)
    {
        return child::inspect(rpc_client, multisig, vault_tx.creator, &vault_tx.message)
            .map_or(ProposalKind::Other, ProposalKind::ChildAction);
    }
    classify_vault_message(&vault_tx.message, multisig)
}

/// True when a config transaction's actions are exactly the canonical rekey
/// brick set for `members` (add the unsignable default member, drop the
/// threshold to 1, remove every current member). Any other config change - an
/// added member, a lowered threshold on its own - is not a rekey and must not
/// be labeled one.
fn is_canonical_rekey(actions: &[crate::squads::ConfigAction], members: &[Member]) -> bool {
    // A real multisig always has at least one member, and an empty baseline
    // collapses the canonical set to a bare AddMember + ChangeThreshold(1) pair
    // that a threshold-weakening config change matches exactly. Never certify a
    // rekey against one, whatever the caller passed.
    if members.is_empty() {
        return false;
    }
    match build_config_actions_for_kind(TransactionKind::Rekey, members) {
        Ok(expected) => actions == expected.as_slice(),
        Err(_) => false,
    }
}

/// Match the complete compiled message, including privileges and unused keys.
pub(super) fn classify_vault_message(
    message: &VaultTransactionMessage,
    multisig: &Pubkey,
) -> ProposalKind {
    if message.account_keys.contains(&SQUADS_MULTISIG_PROGRAM_ID)
        || !message.address_table_lookups.is_empty()
        || message.instructions.iter().any(|ix| {
            usize::from(ix.program_id_index) >= message.account_keys.len()
                || ix
                    .account_indexes
                    .iter()
                    .any(|i| usize::from(*i) >= message.account_keys.len())
        })
    {
        return ProposalKind::Other;
    }
    let gate = get_vault_pda(multisig, 0).0;
    if let Some(target) = Upgrade::recognize(message, gate) {
        return ProposalKind::Upgrade(target);
    }
    for (kind, proposal) in [
        (TransactionKind::Activate, ProposalKind::Activate),
        (TransactionKind::Revoke, ProposalKind::Revoke),
    ] {
        let Ok(expected) = crate::provision::create_feature_gate_transaction_message(gate, kind)
        else {
            return ProposalKind::Unknown;
        };
        if *message == expected.into() {
            return proposal;
        }
    }
    ProposalKind::Other
}

pub(crate) fn proposal_status_label(status: &ProposalStatus) -> &'static str {
    match status {
        ProposalStatus::Draft { .. } => "Draft",
        ProposalStatus::Active { .. } => "Active",
        ProposalStatus::Rejected { .. } => "Rejected",
        ProposalStatus::Approved { .. } => "Approved",
        ProposalStatus::Executing => "Executing",
        ProposalStatus::Executed { .. } => "Executed",
        ProposalStatus::Cancelled { .. } => "Cancelled",
    }
}

/// The unix timestamp at which the proposal entered its current status.
/// `Executing` is a transient legacy state that records none.
pub(crate) fn proposal_status_timestamp(status: &ProposalStatus) -> Option<i64> {
    match status {
        ProposalStatus::Draft { timestamp }
        | ProposalStatus::Active { timestamp }
        | ProposalStatus::Rejected { timestamp }
        | ProposalStatus::Approved { timestamp }
        | ProposalStatus::Executed { timestamp }
        | ProposalStatus::Cancelled { timestamp } => Some(*timestamp),
        ProposalStatus::Executing => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature_gate_program::{activate_feature_funded, revoke_pending_activation};
    use solana_instruction::Instruction;
    use solana_system_interface::instruction::{allocate, assign, transfer};

    fn compile(instructions: &[Instruction]) -> VaultTransactionMessage {
        let payer = instructions[0]
            .accounts
            .first()
            .map_or_else(Pubkey::new_unique, |account| account.pubkey);
        crate::provision::build_squads_transaction_message(&payer, instructions, &[])
            .unwrap()
            .into()
    }

    fn child_kind() -> ProposalKind {
        ProposalKind::ChildAction(ChildSummary {
            multisig: Pubkey::new_unique(),
            index: 1,
            operation: crate::commands::ProposalAction::Approve,
            kind: Some(TransactionKind::Activate),
        })
    }

    fn setup() -> (Pubkey, Pubkey) {
        let multisig = Pubkey::new_unique();
        let feature_gate = get_vault_pda(&multisig, 0).0;
        (multisig, feature_gate)
    }

    #[test]
    fn classifies_genuine_activate_and_revoke() {
        let (multisig, feature_gate) = setup();

        let activate = compile(&activate_feature_funded(&feature_gate));
        assert!(matches!(
            classify_vault_message(&activate, &multisig),
            ProposalKind::Activate
        ));

        let revoke = compile(&[revoke_pending_activation(&feature_gate)]);
        assert!(matches!(
            classify_vault_message(&revoke, &multisig),
            ProposalKind::Revoke
        ));
    }

    #[test]
    fn disguised_system_transactions_are_not_activate() {
        let (multisig, feature_gate) = setup();
        let attacker = Pubkey::new_unique();

        // The core exploit: allocate + assign the feature account to an attacker
        // program instead of Feature111. Pure System, so the old program-id-only
        // classifier labeled it "Activate"; it must now be Other.
        let hijack = compile(&[allocate(&feature_gate, 9), assign(&feature_gate, &attacker)]);
        assert!(matches!(
            classify_vault_message(&hijack, &multisig),
            ProposalKind::Other
        ));

        // Draining the feature account is also pure System, also not an activate.
        let drain = compile(&[transfer(&feature_gate, &attacker, 1_000_000)]);
        assert!(matches!(
            classify_vault_message(&drain, &multisig),
            ProposalKind::Other
        ));

        // An extra hidden instruction after the real activate breaks the match.
        let mut tampered = activate_feature_funded(&feature_gate);
        tampered.push(transfer(&feature_gate, &attacker, 1));
        assert!(matches!(
            classify_vault_message(&compile(&tampered), &multisig),
            ProposalKind::Other
        ));
    }

    #[test]
    fn activate_shape_must_target_the_feature_gate() {
        let (multisig, _feature_gate) = setup();
        let other_account = Pubkey::new_unique();

        // Correct instructions but against the wrong account: not this
        // multisig's activation.
        let wrong_target = compile(&activate_feature_funded(&other_account));
        assert!(matches!(
            classify_vault_message(&wrong_target, &multisig),
            ProposalKind::Other
        ));
    }

    #[test]
    fn only_the_canonical_rekey_action_set_is_a_rekey() {
        use crate::squads::{ConfigAction, Member, Permissions};

        let members = vec![
            Member {
                key: Pubkey::new_unique(),
                permissions: Permissions::all(),
            },
            Member {
                key: Pubkey::new_unique(),
                permissions: Permissions::all(),
            },
        ];

        // The genuine brick set built for these members.
        let canonical = build_config_actions_for_kind(TransactionKind::Rekey, &members).unwrap();
        assert!(is_canonical_rekey(&canonical, &members));

        // A member-adding config change is NOT a rekey.
        let add_attacker = vec![ConfigAction::AddMember {
            new_member: Member {
                key: Pubkey::new_unique(),
                permissions: Permissions::all(),
            },
        }];
        assert!(!is_canonical_rekey(&add_attacker, &members));

        // A lone threshold drop is NOT a rekey.
        let lower_threshold = vec![ConfigAction::ChangeThreshold { new_threshold: 1 }];
        assert!(!is_canonical_rekey(&lower_threshold, &members));

        // The canonical set with an extra malicious action appended is NOT a rekey.
        let mut tampered = canonical.clone();
        tampered.push(ConfigAction::AddMember {
            new_member: Member {
                key: Pubkey::new_unique(),
                permissions: Permissions::all(),
            },
        });
        assert!(!is_canonical_rekey(&tampered, &members));
    }

    /// An unreadable multisig used to default to an empty member list. The
    /// canonical action set for zero members has no RemoveMember entries, so it
    /// collapses to exactly the two actions of a pure threshold weakening -
    /// which would then be certified as a benign "Rekey".
    #[test]
    fn threshold_weakening_is_not_a_rekey_against_an_empty_member_set() {
        use crate::squads::{ConfigAction, Member, Permissions};

        let attack = vec![
            ConfigAction::AddMember {
                new_member: Member {
                    key: Pubkey::default(),
                    permissions: Permissions::all(),
                },
            },
            ConfigAction::ChangeThreshold { new_threshold: 1 },
        ];

        // The collapse this guards against: with no members, the "canonical"
        // set and the attack are byte-identical.
        let collapsed = build_config_actions_for_kind(TransactionKind::Rekey, &[]).unwrap();
        assert_eq!(collapsed, attack);

        // So an empty baseline must never certify a rekey.
        assert!(!is_canonical_rekey(&attack, &[]));

        // Against the real members it is plainly not the canonical set, because
        // that set has to remove each of them.
        let members = vec![Member {
            key: Pubkey::new_unique(),
            permissions: Permissions::all(),
        }];
        assert!(!is_canonical_rekey(&attack, &members));
    }

    #[test]
    fn unsupported_actions_only_allow_rejection_and_unreadable_ones_allow_nothing() {
        for command in [
            ProposalCommand::Approve,
            ProposalCommand::Execute,
            ProposalCommand::Reject,
        ] {
            assert!(ProposalKind::Unknown.check_action(command, 7).is_err());
            for kind in [ProposalKind::Other, ProposalKind::ConfigChange] {
                assert_eq!(
                    kind.check_action(command, 7).is_ok(),
                    matches!(command, ProposalCommand::Reject)
                );
            }
        }
    }

    #[test]
    fn rekey_warning_survives_parent_disclosure() {
        assert!(TransactionKind::Rekey
            .label()
            .contains("PERMANENTLY DISABLES VOTING"));
        let nested = ProposalKind::ChildAction(ChildSummary {
            multisig: Pubkey::new_unique(),
            index: 4,
            operation: crate::commands::ProposalAction::Execute,
            kind: Some(TransactionKind::Rekey),
        });
        assert!(nested.description().contains("permanently disables voting"));
    }

    /// A config transaction can rewrite membership and threshold; a vault
    /// transaction can wrap a child action. They must never share a label.
    #[test]
    fn config_transactions_are_never_labelled_as_vault_transactions() {
        for kind in [ProposalKind::Rekey, ProposalKind::ConfigChange] {
            assert!(
                kind.is_config_transaction(),
                "{} must trigger the config disclosure",
                kind.label()
            );
            assert_ne!(kind.label(), ProposalKind::Other.label());
        }

        for kind in [
            ProposalKind::Activate,
            ProposalKind::Revoke,
            child_kind(),
            ProposalKind::Other,
            ProposalKind::Unknown,
        ] {
            assert!(
                !kind.is_config_transaction(),
                "{} is not a config transaction",
                kind.label()
            );
        }

        // The specific collision this guards: a non-canonical config change used
        // to fall through to Other, whose label claims it is a vault transaction.
        assert_eq!(ProposalKind::Other.label(), "Vault transaction");
        assert!(ProposalKind::ConfigChange.label().contains("Config change"));
    }

    #[test]
    fn unexpected_privileges_and_extra_keys_do_not_match() {
        let (multisig, gate) = setup();
        let mut message = compile(&activate_feature_funded(&gate));
        message.num_writable_signers = 0;
        assert!(!matches!(
            classify_vault_message(&message, &multisig),
            ProposalKind::Activate
        ));
        message.num_writable_signers = 1;
        message.account_keys.push(Pubkey::new_unique());
        assert!(!matches!(
            classify_vault_message(&message, &multisig),
            ProposalKind::Activate
        ));
    }

    #[test]
    fn arbitrary_squads_call_is_reject_only() {
        let (multisig, _feature_gate) = setup();
        let child = compile(&[Instruction {
            program_id: SQUADS_MULTISIG_PROGRAM_ID,
            accounts: vec![],
            data: vec![1, 2, 3],
        }]);
        assert!(matches!(
            classify_vault_message(&child, &multisig),
            ProposalKind::Other
        ));
    }
}
