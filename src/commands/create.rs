use super::proposal::{classify_vault_message, proposal_status_label, ProposalKind};
use crate::commands::TransactionKind;
use crate::output::Output;
use crate::provision::{
    account_read_config, create_feature_gate_transaction_message, create_multisig,
    create_rpc_client, create_transaction_and_proposal_message, fetch_proposal,
    fetch_squads_multisig_if_present, fetch_vault_transaction,
};
use crate::squads::{
    get_multisig_pda, get_proposal_pda, get_vault_pda, Member, Multisig, Permissions,
    ProposalStatus, VaultTransaction, PERMISSION_INITIATE,
};
use crate::transaction;
use crate::utils::*;
use crate::verification::{classify_feature_account, is_autonomous, FeatureGateStatus};
use colored::*;
use eyre::{ensure, Result, WrapErr};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;

pub fn create_command(
    config: &mut Config,
    threshold: Option<u16>,
    keypair_path: Option<String>,
) -> Result<()> {
    // Keep existing behaviour, but discard returned deployments
    let _ = create_command_with_deployments(config, threshold, keypair_path)?;
    Ok(())
}

/// Variant of `create_command` that returns deployment details (used by E2E tests).
pub fn create_command_with_deployments(
    config: &mut Config,
    threshold: Option<u16>,
    keypair_path: Option<String>,
) -> Result<Vec<DeploymentResult>> {
    create_with_key_generator(
        config,
        threshold,
        keypair_path,
        false,
        || Ok(Keypair::new()),
    )
}

pub(crate) fn create_with_key_generator(
    config: &mut Config,
    threshold: Option<u16>,
    keypair_path: Option<String>,
    persisted: bool,
    generate: impl FnOnce() -> Result<Keypair>,
) -> Result<Vec<DeploymentResult>> {
    println!(
        "{}",
        "🚀 Creating feature gate multisig configuration"
            .bright_cyan()
            .bold()
    );

    // Collect configuration and members
    let (final_threshold, mut members) = review_and_collect_configuration(config, threshold)?;

    // Load fee payer signer from CLI arg or config (supports hardware wallets via usb://ledger)
    let fee_payer_path = keypair_path
        .or_else(|| config.fee_payer_path.clone())
        .ok_or_else(|| eyre::eyre!("Fee payer keypair path is required"))?;

    let fee_payer_signer = load_signer(&fee_payer_path, "fee payer")?;

    // Create setup keypair (always separate from fee payer)
    let setup_keypair = Keypair::new();
    let setup_pubkey = setup_keypair.pubkey();

    // Add contributor as a member with permission 1 (bitmask for Initiate only)
    members.insert(
        0,
        Member {
            key: setup_pubkey,
            permissions: Permissions {
                mask: PERMISSION_INITIATE,
            },
        },
    );

    // Last gate before anything is signed: whatever path produced this list,
    // Squads rejects repeats.
    ensure_unique_members(&members)?;

    let networks = deployment_networks(config)?;
    let payer = fee_payer_signer.pubkey();
    // An ephemeral key is always new. Avoid grinding if a cluster is underfunded.
    if !persisted {
        check_fee_payer_balance_on_networks(&payer, &networks, 0.05)?;
    }
    let create_key = generate()?;
    ensure!(
        create_key.pubkey() != payer && !members.iter().any(|m| m.key == create_key.pubkey()),
        "Use a dedicated creation keypair separate from the fee payer and members"
    );

    let address = get_multisig_pda(&create_key.pubkey()).0;
    let (pending, mut failures) = preflight_networks(
        networks,
        &address,
        &members[1..],
        final_threshold,
        persisted,
    )?;
    if persisted && !pending.is_empty() {
        check_fee_payer_balance_on_networks(&payer, &pending, 0.05)?;
    }

    let mut deployments = Vec::new();
    for url in pending {
        match deploy_to_single_network(
            &url,
            &create_key,
            &setup_keypair,
            &fee_payer_signer,
            &members,
            final_threshold,
        ) {
            Ok(deployment) => deployments.push(deployment),
            Err(e) => {
                Output::error(&format!("Failed to deploy on {url}: {e:#}"));
                failures.push(url);
            }
        }
    }

    // Save updated configuration (excluding contributor key)
    if !deployments.is_empty() {
        print_deployment_summary(&deployments, &members, final_threshold);
        config.threshold = final_threshold;
        config.members = members
            .iter()
            .skip(1) // Skip contributor (index 0)
            .map(|member| member.key.to_string())
            .collect();

        save_config(config)?;
        println!(
            "\n{} Configuration saved for future use",
            "💾".bright_green()
        );
    }

    ensure!(
        failures.is_empty(),
        "Deployment failed on {} cluster(s): {}. Check on-chain state. {}",
        failures.len(),
        failures.join(", "),
        if persisted {
            "Reuse the same --create-keypair file to keep the same multisig and feature gate."
        } else {
            "No creation key was saved. Rerunning create will generate a different multisig and feature gate."
        }
    );
    Ok(deployments)
}

fn deployment_networks(config: &Config) -> Result<Vec<String>> {
    let (use_saved, mut networks) = choose_network_mode(config, true)?;
    if !use_saved {
        networks.clear();
        loop {
            networks.push(prompt_for_network(config)?);
            if !inquire::Confirm::new("Add another network before deployment?")
                .with_default(false)
                .prompt()?
            {
                break;
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    networks.retain(|url| seen.insert(url.clone()));
    Ok(networks)
}

/// Return the clusters that need a new multisig and the ones that need a retry.
/// A governance conflict stops the whole run before any signatures are collected.
fn preflight_networks(
    networks: Vec<String>,
    address: &Pubkey,
    voters: &[Member],
    threshold: u16,
    persisted: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut failures = Vec::new();
    let mut pending = Vec::new();
    for url in networks {
        let rpc = create_rpc_client(&url);
        match fetch_squads_multisig_if_present(&rpc, address, "multisig") {
            Ok(None) => pending.push(url),
            Ok(Some(ms)) => {
                check_governance(&ms, voters, threshold).map_err(|e| {
                    eyre::eyre!(
                        "Governance mismatch on {url} for {address}. {e}. No transactions sent."
                    )
                })?;
                match check_existing_deployment(&rpc, address, &ms) {
                    Ok(()) => Output::success(&format!(
                        "Already deployed on {url}. Skipping multisig {address}, feature gate {}",
                        get_vault_pda(address, 0).0
                    )),
                    Err(e) => {
                        Output::error(&format!("Existing multisig {address} on {url}: {e:#}"));
                        failures.push(url);
                    }
                }
            }
            Err(e) if persisted && e.is::<solana_rpc_client_api::client_error::Error>() => {
                // A saved key allows retrying an unreachable cluster later.
                Output::error(&format!("Cannot check {url}: {e:#}"));
                failures.push(url);
            }
            Err(e) => {
                return Err(eyre::eyre!(
                    "Cannot check {url}: {e:#}. No transactions sent."
                ))
            }
        }
    }
    Ok((pending, failures))
}

fn deploy_to_single_network(
    rpc_url: &str,
    create_key: &Keypair,
    setup_keypair: &Keypair,
    fee_payer_signer: &dyn Signer,
    members: &[Member],
    threshold: u16,
) -> Result<DeploymentResult> {
    let rpc_client = create_rpc_client(rpc_url);
    let (multisig_address, signature) = create_multisig(
        rpc_url.to_string(),
        fee_payer_signer,
        create_key,
        members.to_vec(),
        threshold,
    )
    .map_err(|e| eyre::eyre!("Failed to create multisig: {}", e))?;

    let vault_address = get_vault_pda(&multisig_address, 0).0;

    // Create the initial activation vault proposal at index 1.
    let activation_message =
        create_feature_gate_transaction_message(vault_address, TransactionKind::Activate)?;
    let blockhash = rpc_client.get_latest_blockhash()?;
    let (message, _tx_pda, _proposal_pda) = create_transaction_and_proposal_message(
        &fee_payer_signer.pubkey(),
        &setup_keypair.pubkey(),
        &multisig_address,
        1,
        0,
        activation_message,
        blockhash,
    )?;
    let transaction = transaction::sign(message, &[fee_payer_signer, setup_keypair])?;
    crate::provision::send_and_confirm_transaction(&transaction, &rpc_client)
        .map_err(|e| eyre::eyre!("Failed to create activation proposal: {}", e))?;

    // Fund the vault address (feature gate account) with rent-exempt lamports
    create_and_send_funding_transaction(rpc_url, fee_payer_signer, &vault_address)?;

    Ok(DeploymentResult {
        rpc_url: rpc_url.to_string(),
        multisig_address,
        vault_address,
        transaction_signature: signature,
    })
}

fn check_governance(ms: &Multisig, voters: &[Member], threshold: u16) -> Result<()> {
    ensure!(
        ms.threshold == threshold,
        "Existing threshold {} differs from requested {threshold}",
        ms.threshold
    );
    ensure!(
        is_autonomous(ms) && ms.time_lock == 0 && ms.rent_collector.is_none(),
        "Unexpected config authority, time lock or rent collector"
    );
    // A new run has a different setup key. Only that one Initiate-only
    // identity may differ. Compare all other members including their masks.
    ensure_unique_members(&ms.members)?;
    ensure!(
        ms.members.len() == voters.len() + 1
            && voters.iter().all(|v| ms.members.contains(v))
            && ms
                .members
                .iter()
                .any(|m| m.permissions.mask == PERMISSION_INITIATE && m.key != ms.create_key),
        "Existing members or permissions differ from the requested configuration"
    );
    Ok(())
}

fn check_existing_deployment(rpc: &RpcClient, address: &Pubkey, ms: &Multisig) -> Result<()> {
    let vault = get_vault_pda(address, 0).0;
    let rent = feature_gate_rent(rpc)?;
    let account = rpc
        .get_ui_account_with_config(&vault, account_read_config(rpc))?
        .value;
    let balance = if let Some(acc) = account {
        let acc = acc
            .to_account()
            .ok_or_else(|| eyre::eyre!("Cannot decode feature gate {vault}"))?;
        check_vault(&vault, &acc.owner, &acc.data, acc.executable)?;
        acc.lamports
    } else {
        0
    };
    let shortfall = rent.saturating_sub(balance);
    if shortfall > 0 {
        Output::warning(&format!(
            "Missing rent funding for feature gate {vault}. Short by {shortfall} lamports."
        ));
    }
    ensure!(
        ms.transaction_index > 0,
        "Missing activation proposal #1. An existing member can use propose --kind activate --multisig {address} on this cluster."
    );
    let proposal =
        fetch_proposal(rpc, address, 1).wrap_err("Cannot verify activation proposal #1")?;
    let tx =
        fetch_vault_transaction(rpc, address, 1).wrap_err("Cannot verify vault transaction #1")?;
    check_activation(address, &tx, &proposal.status, ms.stale_transaction_index)?;
    ensure!(
        shortfall == 0,
        "Incomplete funding for feature gate {vault}"
    );
    Ok(())
}

fn check_vault(vault: &Pubkey, owner: &Pubkey, data: &[u8], executable: bool) -> Result<()> {
    let status = classify_feature_account(owner, data);
    ensure!(
        !executable
            && !matches!(status, FeatureGateStatus::Unexpected { .. })
            && (status != FeatureGateStatus::Fresh || data.is_empty()),
        "Unexpected owner or data for feature gate {vault}"
    );
    Ok(())
}

fn check_activation(
    address: &Pubkey,
    tx: &VaultTransaction,
    status: &ProposalStatus,
    stale_index: u64,
) -> Result<()> {
    ensure!(
        tx.ephemeral_signer_bumps.is_empty()
            && matches!(
                classify_vault_message(&tx.message, address),
                ProposalKind::Activate
            ),
        "Proposal #1 is not the expected activation"
    );
    Output::field("Activation proposal #1", proposal_status_label(status));
    ensure!(
        matches!(
            status,
            ProposalStatus::Approved { .. } | ProposalStatus::Executed { .. }
        ) || (matches!(status, ProposalStatus::Active { .. }) && stale_index == 0),
        "Activation proposal #1 is stale or inactive. Review it with show {address} --index 1"
    );
    Ok(())
}

fn print_deployment_summary(deployments: &[DeploymentResult], members: &[Member], threshold: u16) {
    // All deployments share the same multisig/vault addresses, so use the first one
    let deployment = &deployments[0];

    println!();
    Output::header("👀 Newly Created Deployments");

    // Always name the networks. Listing them only for multi-network runs meant a
    // partial deployment printed no cluster at all, leaving no way to tell from
    // the summary where the multisig actually exists.
    println!();
    Output::field("Networks deployed", &deployments.len().to_string());
    for d in deployments {
        println!(
            "  {} {} ({})",
            "✓".bright_green(),
            get_network_display(&d.rpc_url).bright_white(),
            d.rpc_url
        );
    }

    // Feature Gate ID is the vault address (index 0)
    let feature_gate_id = deployment.vault_address;

    // Calculate proposal PDA for the pre-created activation proposal.
    let activation_proposal_pda = get_proposal_pda(&deployment.multisig_address, 1).0;

    println!("\n{}", "⚙️ General Info".bright_white().bold());
    println!();
    Output::field(
        "Feature Gate Multisig",
        &deployment.multisig_address.to_string(),
    );
    Output::field("Feature Gate ID", &feature_gate_id.to_string());

    println!("\n{}", "⚙️ Config Parameters".bright_white().bold());
    println!();
    Output::field("Members", &members.len().to_string());

    // Display members with their permissions
    for (i, member) in members.iter().enumerate() {
        let perms = decode_permissions(member.permissions.mask);
        let role_indicator = if member.permissions.mask == 1 {
            " (Contributor)"
        } else {
            ""
        };
        let member_display = format!("{}{} ({})", member.key, role_indicator, perms.join(", "));
        let member_label = if member.permissions.mask == 1 {
            "Temporary Setup Keypair".to_string()
        } else {
            format!("Member {}", i + 1)
        };
        println!(
            "  {} {}: {}",
            "✓".bright_green(),
            member_label,
            member_display.bright_white()
        );
    }
    println!();
    Output::field("Threshold", &threshold.to_string());

    println!("\n{}", "⚙️ Pre-Created Proposals".bright_white().bold());
    println!();
    println!(
        "  {} Index 1: {}",
        "🔹".bright_cyan(),
        "Activation".bright_white().bold()
    );
    println!(
        "     Address: {}",
        activation_proposal_pda.to_string().bright_green()
    );
    println!("     Type: Vault Transaction");
    let voting_member_count = members
        .iter()
        .filter(|m| m.permissions.mask & crate::squads::PERMISSION_VOTE != 0)
        .count();
    // Denominator is the voting member count, not the threshold repeated:
    // "3/3" reads as "every member must approve".
    println!(
        "     Requires: {}/{} approvals",
        threshold, voting_member_count
    );
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_vault_must_have_the_expected_owner_and_data() {
        use crate::feature_gate_program::{FEATURE_ACCOUNT_SIZE, FEATURE_GATE_PROGRAM_ID};
        let vault = Pubkey::new_unique();
        let system = solana_system_interface::program::ID;
        let gate = FEATURE_GATE_PROGRAM_ID;
        assert!(check_vault(&vault, &system, &[], false).is_ok());
        assert!(check_vault(&vault, &gate, &[0; FEATURE_ACCOUNT_SIZE], false).is_ok());
        assert!(check_vault(&vault, &system, &[0], false).is_err());
        assert!(check_vault(&vault, &gate, &[], false).is_err());
        assert!(check_vault(&vault, &Pubkey::new_unique(), &[], false).is_err());
        assert!(check_vault(&vault, &system, &[], true).is_err());
    }

    #[test]
    fn existing_proposal_must_be_an_actionable_or_executed_activation() {
        use ProposalStatus::*;
        let address = Pubkey::new_unique();
        let (vault, vault_bump) = get_vault_pda(&address, 0);
        let message = |kind| {
            create_feature_gate_transaction_message(vault, kind)
                .unwrap()
                .into()
        };
        let mut tx = VaultTransaction {
            multisig: address,
            creator: Pubkey::new_unique(),
            index: 1,
            bump: 0,
            vault_index: 0,
            vault_bump,
            ephemeral_signer_bumps: vec![],
            message: message(TransactionKind::Activate),
        };
        let active = Active { timestamp: 0 };
        assert!(check_activation(&address, &tx, &active, 0).is_ok());
        assert!(check_activation(&address, &tx, &active, 1).is_err());
        // Approved vault transactions remain executable after a config change.
        assert!(check_activation(&address, &tx, &Approved { timestamp: 0 }, 1).is_ok());
        assert!(check_activation(&address, &tx, &Executed { timestamp: 0 }, 1).is_ok());
        for status in [
            Draft { timestamp: 0 },
            Rejected { timestamp: 0 },
            Cancelled { timestamp: 0 },
            Executing,
        ] {
            assert!(check_activation(&address, &tx, &status, 0).is_err());
        }
        tx.ephemeral_signer_bumps.push(1);
        assert!(check_activation(&address, &tx, &active, 0).is_err());
        tx.ephemeral_signer_bumps.clear();
        tx.message = message(TransactionKind::Revoke);
        assert!(check_activation(&address, &tx, &active, 0).is_err());
    }

    #[test]
    fn retries_require_matching_governance_except_for_the_setup_key() {
        let voter = Member {
            key: Pubkey::new_unique(),
            permissions: Permissions::all(),
        };
        let voters = [voter.clone()];
        let setup = Member {
            key: Pubkey::new_unique(),
            permissions: Permissions {
                mask: PERMISSION_INITIATE,
            },
        };
        let ms = Multisig {
            create_key: Pubkey::new_unique(),
            config_authority: Pubkey::default(),
            threshold: 1,
            time_lock: 0,
            transaction_index: 1,
            stale_transaction_index: 0,
            rent_collector: None,
            bump: 0,
            members: vec![voter, setup],
        };
        let matches = |state: &Multisig| check_governance(state, &voters, 1).is_ok();
        assert!(matches(&ms));
        let mut other = ms.clone();
        other.members.reverse();
        other.members[0].key = Pubkey::new_unique();
        assert!(matches(&other));
        let reject = |change: fn(&mut Multisig)| {
            let mut altered = ms.clone();
            change(&mut altered);
            assert!(!matches(&altered));
        };
        reject(|m| m.threshold = 2);
        reject(|m| m.time_lock = 1);
        reject(|m| m.config_authority = Pubkey::new_unique());
        reject(|m| m.rent_collector = Some(Pubkey::new_unique()));
        reject(|m| m.members.truncate(1));
        reject(|m| m.members[1].key = m.create_key);
        reject(|m| m.members[1].key = m.members[0].key);
        reject(|m| m.members[1].permissions = Permissions::all());
        reject(|m| m.members[0].permissions.mask &= !PERMISSION_INITIATE);
        reject(|m| m.members[0].key = Pubkey::new_unique());
        reject(|m| {
            let mut extra = m.members[1].clone();
            extra.key = Pubkey::new_unique();
            m.members.push(extra);
        });
    }
}
