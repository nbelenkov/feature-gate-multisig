//! Build and recognize the two-level Squads actions supported by this CLI.
//! The same builders define what goes on chain and what we recognize on read.

use super::transaction_generation::{
    build_config_actions_for_kind, ProposalAction, TransactionKind,
};
use crate::provision::{
    create_child_create_config_transaction_and_proposal_message,
    create_child_create_vault_transaction_and_proposal_message,
    create_child_execute_config_transaction_message, create_child_execute_transaction_message,
    create_feature_gate_transaction_message, fetch_squads_multisig,
};
use crate::squads::{
    deserialize_squads_account, get_proposal_pda, get_vault_pda, ConfigAction,
    MultisigCreateProposalArgs, Proposal, TransactionMessage, VaultTransactionMessage,
    CONFIG_TRANSACTION_CREATE_DISCRIMINATOR, CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR,
    CREATE_PROPOSAL_DISCRIMINATOR, CREATE_TRANSACTION_DISCRIMINATOR,
    EXECUTE_TRANSACTION_DISCRIMINATOR, PROPOSAL_ACCOUNT_DISCRIMINATOR,
    PROPOSAL_APPROVE_DISCRIMINATOR, PROPOSAL_REJECT_DISCRIMINATOR, SQUADS_MULTISIG_PROGRAM_ID,
};
use crate::utils::{
    create_child_vote_approve_transaction_message, create_child_vote_reject_transaction_message,
};
use eyre::Result;
use solana_instruction::AccountMeta;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;

pub(super) enum ChildAction {
    Approve,
    Reject,
    ExecuteVault(Vec<AccountMeta>),
    ExecuteConfig,
    CreateVault(TransactionMessage),
    CreateConfig(Vec<ConfigAction>),
}

impl ChildAction {
    pub(super) fn operation(&self) -> ProposalAction {
        match self {
            Self::Approve => ProposalAction::Approve,
            Self::Reject => ProposalAction::Reject,
            Self::ExecuteVault(_) | Self::ExecuteConfig => ProposalAction::Execute,
            Self::CreateVault(_) | Self::CreateConfig(_) => ProposalAction::Create,
        }
    }

    pub(super) fn message(
        self,
        child: Pubkey,
        index: u64,
        vault: Pubkey,
        rent_payer: Pubkey,
    ) -> Result<TransactionMessage> {
        match self {
            Self::Approve => create_child_vote_approve_transaction_message(child, index, vault),
            Self::Reject => create_child_vote_reject_transaction_message(child, index, vault),
            Self::ExecuteVault(accounts) => {
                create_child_execute_transaction_message(child, index, vault, accounts)
            }
            Self::ExecuteConfig => {
                create_child_execute_config_transaction_message(child, index, vault)
            }
            Self::CreateVault(message) => {
                create_child_create_vault_transaction_and_proposal_message(
                    child, index, vault, rent_payer, message,
                )
            }
            Self::CreateConfig(actions) => {
                create_child_create_config_transaction_and_proposal_message(
                    child,
                    index,
                    vault,
                    rent_payer,
                    actions,
                    Some("Rekey multisig - disable voting".to_string()),
                )
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ChildSummary {
    pub multisig: Pubkey,
    pub index: u64,
    pub operation: ProposalAction,
    // Only a canonical reject vote may target an unsupported transaction.
    pub kind: Option<TransactionKind>,
}

// A vote only stores the proposal PDA. Recover its index from the child account
// and check the PDA before using that index to look up the transaction.
fn proposal_index(rpc: &RpcClient, child: &Pubkey, address: &Pubkey) -> Option<u64> {
    let account = rpc.get_account(address).ok()?;
    if account.owner != SQUADS_MULTISIG_PROGRAM_ID {
        return None;
    }
    let proposal: Proposal = deserialize_squads_account(
        &account.data,
        PROPOSAL_ACCOUNT_DISCRIMINATOR,
        "child proposal",
    )
    .ok()?;
    let index = proposal.transaction_index;
    (proposal.multisig == *child && get_proposal_pda(child, index).0 == *address).then_some(index)
}

pub(super) fn inspect(
    rpc: &RpcClient,
    parent: &Pubkey,
    creator: Pubkey,
    message: &VaultTransactionMessage,
) -> Option<ChildSummary> {
    let first = message.instructions.first()?;
    let key = |position: usize| {
        message
            .account_keys
            .get(usize::from(*first.account_indexes.get(position)?))
            .copied()
    };
    let child = key(0)?;
    if child == *parent
        || message
            .account_keys
            .get(usize::from(first.program_id_index))?
            != &SQUADS_MULTISIG_PROGRAM_ID
    {
        return None;
    }
    let vault = get_vault_pda(parent, 0).0;
    let discriminator = first.data.get(..8)?;
    // Treat decoded fields as candidates only. Rebuild and compare every byte
    // and account privilege before reporting a specific action.
    let (index, kind, action) = match message.instructions.as_slice() {
        [_, proposal] => {
            let args: MultisigCreateProposalArgs =
                borsh::from_slice(proposal.data.strip_prefix(CREATE_PROPOSAL_DISCRIMINATOR)?)
                    .ok()?;
            let index = args.transaction_index;
            // This CLI embeds the proposing wallet as the rent payer.
            if index == 0 || key(3)? != creator {
                return None;
            }
            if discriminator == CREATE_TRANSACTION_DISCRIMINATOR {
                for kind in [TransactionKind::Activate, TransactionKind::Revoke] {
                    let inner =
                        create_feature_gate_transaction_message(get_vault_pda(&child, 0).0, kind)
                            .ok()?;
                    let expected = ChildAction::CreateVault(inner)
                        .message(child, index, vault, creator)
                        .ok()?;
                    if *message == expected.into() {
                        return Some(ChildSummary {
                            multisig: child,
                            index,
                            operation: ProposalAction::Create,
                            kind: Some(kind),
                        });
                    }
                }
                return None;
            }
            if discriminator != CONFIG_TRANSACTION_CREATE_DISCRIMINATOR {
                return None;
            }
            let ms = fetch_squads_multisig(rpc, &child, "child multisig").ok()?;
            if ms.members.is_empty() {
                return None;
            }
            let actions =
                build_config_actions_for_kind(TransactionKind::Rekey, &ms.members).ok()?;
            (
                index,
                Some(TransactionKind::Rekey),
                ChildAction::CreateConfig(actions),
            )
        }
        [_] => {
            let proposal_position = match discriminator {
                PROPOSAL_APPROVE_DISCRIMINATOR
                | PROPOSAL_REJECT_DISCRIMINATOR
                | CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR => 2,
                EXECUTE_TRANSACTION_DISCRIMINATOR => 1,
                _ => return None,
            };
            let index = proposal_index(rpc, &child, &key(proposal_position)?)?;
            let target = super::proposal::describe_direct_transaction(rpc, &child, index);
            if target.is_unverifiable() {
                return None;
            }
            let kind = target.transaction_kind();
            let action = match discriminator {
                PROPOSAL_APPROVE_DISCRIMINATOR if kind.is_some() => ChildAction::Approve,
                PROPOSAL_REJECT_DISCRIMINATOR => ChildAction::Reject,
                CONFIG_TRANSACTION_EXECUTE_DISCRIMINATOR
                    if kind == Some(TransactionKind::Rekey) =>
                {
                    ChildAction::ExecuteConfig
                }
                EXECUTE_TRANSACTION_DISCRIMINATOR => {
                    let inner: VaultTransactionMessage =
                        create_feature_gate_transaction_message(get_vault_pda(&child, 0).0, kind?)
                            .ok()?
                            .into();
                    ChildAction::ExecuteVault(inner.execution_account_metas().ok()?)
                }
                _ => return None,
            };
            (index, kind, action)
        }
        _ => return None,
    };
    let operation = action.operation();
    let expected = action.message(child, index, vault, creator).ok()?;
    (*message == expected.into()).then_some(ChildSummary {
        multisig: child,
        index,
        operation,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(
        parent: Pubkey,
        child: Pubkey,
        payer: Pubkey,
        kind: TransactionKind,
    ) -> VaultTransactionMessage {
        let inner =
            create_feature_gate_transaction_message(get_vault_pda(&child, 0).0, kind).unwrap();
        ChildAction::CreateVault(inner)
            .message(child, 7, get_vault_pda(&parent, 0).0, payer)
            .unwrap()
            .into()
    }

    #[test]
    fn recognizes_parent_activation_from_27021d2() {
        // Compact Squads message generated by the CLI at 27021d2. Rebuilding
        // this input at test time would hide drift in the instruction builders.
        let bytes = include_bytes!("../../tests/fixtures/parent-create-activation.bin");
        let message: TransactionMessage = borsh::from_slice(bytes).unwrap();
        let summary = inspect(
            &RpcClient::new_mock("fails"),
            &Pubkey::new_from_array([1; 32]),
            Pubkey::new_from_array([3; 32]),
            &message.into(),
        )
        .unwrap();
        assert_eq!(summary.multisig, Pubkey::new_from_array([2; 32]));
        assert_eq!(summary.index, 7);
        assert_eq!(summary.kind, Some(TransactionKind::Activate));
        assert!(matches!(summary.operation, ProposalAction::Create));
    }

    #[test]
    fn creation_binds_both_instructions_to_the_child_and_payer() {
        let rpc = RpcClient::new_mock("fails");
        let parent = Pubkey::new_unique();
        let child = Pubkey::new_unique();
        let payer = Pubkey::new_unique();

        for kind in [TransactionKind::Activate, TransactionKind::Revoke] {
            let message = create(parent, child, payer, kind);
            let summary = inspect(&rpc, &parent, payer, &message).unwrap();
            assert!(matches!(summary.operation, ProposalAction::Create));
            assert_eq!(summary.kind, Some(kind));
            assert_eq!(summary.multisig, child);
            assert_eq!(summary.index, 7);
            assert!(inspect(&rpc, &Pubkey::new_unique(), payer, &message).is_none());
            assert!(inspect(&rpc, &parent, Pubkey::new_unique(), &message).is_none());
        }
    }

    #[test]
    fn malformed_child_actions_are_not_recognized() {
        let rpc = RpcClient::new_mock("fails");
        let parent = Pubkey::new_unique();
        let child = Pubkey::new_unique();
        let payer = Pubkey::new_unique();
        let original = create(parent, child, payer, TransactionKind::Activate);
        let reject = |change: fn(&mut VaultTransactionMessage)| {
            let mut message = original.clone();
            change(&mut message);
            assert!(inspect(&rpc, &parent, payer, &message).is_none());
        };
        reject(|m| m.num_writable_signers = 0);
        reject(|m| m.account_keys.push(Pubkey::new_unique()));
        reject(|m| m.instructions[0].account_indexes[0] = u8::MAX);
        reject(|m| m.instructions[0].data.push(0));
        reject(|m| m.instructions[1].data[8] ^= 1);
        reject(|m| m.instructions.push(m.instructions[0].clone()));
        reject(|m| m.instructions.truncate(1));
    }
}
