# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `create --create-keypair <PATH>` saves or reuses a dedicated Solana
  keypair to deploy the same addresses across runs.
- `create` can search for a vanity feature gate ID, multisig address, or
  both using Base58 prefixes and suffixes.

### Changed

- `create` checks governance and fee payer balances across selected clusters
  before signing. It skips matching deployments, reports incomplete ones
  and exits non-zero if any cluster fails.
- The CLI signs Solana v1 transactions. Existing Squads proposals can still be
  approved and executed. RPC endpoints and hardware wallets must support v1.
- The Rust builders `create_transaction_and_proposal_message`,
  `create_vote_proposal_message`, `create_execute_transaction_message` and
  `create_execute_config_transaction_message` now return v1 messages.
- `create_multisig` and `create_transaction_and_proposal_message` use fixed
  budgets. The Rust fee and compute overrides and `DEFAULT_PRIORITY_FEE`
  have been removed. CLI priority fees remain 250 lamports for multisig
  creation and 1,500 lamports for vault proposal creation.

## [0.6.0] - 2026-11-04

### Added

- Keystone hardware wallet support: `usb://keystone` is accepted anywhere
  `usb://ledger` is, including `check-signer` and as `fee_payer_path`.

### Changed

- The Solana crates move from 3.1 to 4.4, with `solana-message` and
  `solana-transaction` to 5.1. This is what makes the Keystone signer
  available. **Requires Rust 1.98.1 or newer**; cargo refuses to build on an
  older toolchain and names the version it needs.
- The dependency tree grows from 464 to 537 packages.
- `deny.toml` allows CC0-1.0, which `bip39`, `bitcoin_hashes` and
  `hex-conservative` require and the Keystone signer pulls in. Note that
  CC0-1.0 does not grant patent rights. It also ignores RUSTSEC-2024-0436
  (`paste`) and RUSTSEC-2024-0449 (`unsafe-libyaml`), both unmaintained-crate
  notices rather than vulnerabilities.

### Security

- The upgrade moves `zstd` to 0.14.3, `zstd-safe` to 8.2.0 and `zstd-sys` to
  2.1.2, clearing RUSTSEC-2026-0391, 0398, 0403 and 0410. `zstd` decompresses
  RPC account data, so these were reachable; the fixes needed semver-major
  jumps that only the upstream bump could deliver.

## [0.5.2] - 2026-10-23

### Security

- `webpki-roots` 1.0.11, which drops `emSign Root CA - C1` and
  `emSign ECC Root CA - C3` on top of the `emSign ECC Root CA - G3` removed in
  0.5.1. NSS 3.131.1 removed all three; the latter two under a separate Mozilla
  bug from the key-compromise one. `emSign Root CA - G1` remains trusted.
- `rustls-webpki` 0.103.16 rejects any certificate path containing one of the
  compromised emSign intermediate keys, whatever the configured trust anchors
  allow (RUSTSEC-2026-0382). This completes what 0.5.1 started: removing the
  root closed the direct path, but a chain through a cross-signed intermediate
  could still validate, since this client does no revocation checking.
- `rustls` 0.23.46, covering four further advisories: TLS secrets reachable
  through `Debug` on client session values (RUSTSEC-2026-0346), buffered
  application data sent to the outer server after an ECH rejection
  (RUSTSEC-2026-0347), up to 1 GiB allocated during Brotli certificate
  decompression before the certificate is authenticated (RUSTSEC-2026-0348),
  and an unauthenticated `ServerHello` able to downgrade later connections to
  classical key exchange (RUSTSEC-2026-0349).

## [0.5.1] - 2026-10-21

### Security

- `webpki-roots` 1.0.10, which drops `emSign ECC Root CA - G3`. Eight eMudhra
  intermediate CA keys were generated with weak entropy and could be recovered
  from the public certificates, letting anyone forge a trusted certificate for
  any host. This tool compiles its root store into the binary rather than
  reading the operating system's, so a vendor or OS trust-store update does not
  reach it: 0.5.0 and earlier keep trusting that root until rebuilt. Reinstall
  from this tag.

## [0.5.0] - 2026-09-23

### Security

- `E2E_TEST_MODE`, which auto-confirms every prompt including irreversible
  config changes, is now behind the `e2e-harness` cargo feature and compiled
  out of release builds. Builds that carry it warn on every run, whether or not
  the variable is set.
- Environment flags are enabled by value rather than by presence, so
  `FEATURE_GATE_MULTISIG_ASSUME_YES=false` no longer enables `--yes` behaviour.
- RPC endpoints are checked on the parsed host instead of a substring of the
  whole URL. A typo like `https://ssolana.com/mainnet` used to pass silently
  because the string contained "solana.com".
- Plain `http://` is refused unless the host is the loopback interface. A
  governance action should not be sent, nor its reply trusted, over a
  connection anything on the path can rewrite. Both the CLI and the interactive
  prompt apply the same rule.
- The member-set check is no longer inert: when no `KNOWN_SIGNERS` set is
  vendored into the build, the configured `members` list is used instead, and
  `verify` names which expectation it checked. With no expectation at all it
  refuses on mainnet.
- `rustls` 0.23.45 for RUSTSEC-2026-0285.

### Added

- `check-signer`: resolve a keypair path (including `usb://ledger`) to its
  public key and report whether it can act on a given multisig, and what it may
  do. Signs nothing, so signers can confirm their setup before an activation
  depends on it. Takes `--network` for scripted runs.
- Revoke and Rekey appear in the interactive menus, rather than being reachable
  only from the CLI.
- `propose`, `approve`, `reject`, and `execute` print the on-chain action,
  multisig, feature gate, and network before signing; `--yes` does not
  suppress it.
- `show`: the proposal table shows vote progress against cutoffs and how long
  ago each proposal changed state; the member count breaks out voting vs
  non-voting; time locks render with units.

### Changed

- Addresses and `--network` values are parsed when the command starts, so a
  malformed one is reported before any prompt or network call rather than by
  whichever call site happened to check it.
- `verify` exits non-zero for a rekeyed multisig or an unexpected member set,
  so `verify && approve` cannot proceed past either. Both previously only
  warned.
- A multisig rekeyed on every configured network is reported as DECOMMISSIONED
  rather than as a failed correctness check. It is a deliberate end state, and
  the exit code stays non-zero.
- A rekeyed multisig's feature gate is marked permanent, since no proposal can
  activate or revoke it again.
- The owner check is skipped on a rekeyed multisig instead of restating the
  rekey once per removed signer. `check-signer` warns on one too.
- `create` refuses a duplicate member before anything is signed.
- `show` checks owners against the configured set the same way `verify` does,
  and gives the same hint on how to populate it.
- A failed action in interactive mode is reported and returns to the menu. An
  unreachable endpoint or a rejected input is a reason to retry, not to end the
  session.

### Fixed

- Hardware wallets work at all: `solana-remote-wallet` is now a direct
  dependency with `hidapi` compiled in. Previously every `usb://ledger` use
  failed with "hidapi crate compilation disabled in solana-remote-wallet".
- The non-interactive subcommands refuse an action the proposal's status or
  staleness cannot accept (matching the interactive picker), instead of sending
  a transaction the Squads program rejects with a raw `InvalidProposalStatus`.
- The interactive picker stops when it cannot list proposals, instead of
  offering an index derived from a failed read.
- A malformed entry in the configured `members` list can no longer match the
  rekeyed member key.
- DECOMMISSIONED is claimed only when every configured network was read. A
  network that did not answer holds a copy the run never saw.
- The deployment summary reported `Requires: <threshold>/<threshold> approvals`;
  the denominator is now the number of voting members.
- README and `docs/WORKFLOWS.md` accuracy: the revoke error name, `--kind`
  usage, the interactive step order, and which parent-member permissions each
  action needs.

## [0.4.0] - 2026-08-12

### Changed

- Cluster identity is established in a way the endpoint cannot relax. Answering
  "not mainnet" previously skipped the immutability and bytecode-hash
  assertions, letting the party being checked choose how strictly it was
  checked. A mainnet fork on a custom URL stays strict; a URL naming mainnet
  whose chain disagrees is refused. Governance actions establish the cluster
  before signing, since a signature is bound to a cluster only by the blockhash
  the endpoint supplies.
- `verify` fails when a check runs and reports a problem, not only when a check
  cannot run: a failed bytecode hash, a mutable program on mainnet, a
  non-autonomous multisig, or cross-network drift. A time lock and a completed
  rekey remain warnings, being intended states.
- A config transaction is labelled as one everywhere. It previously shared the
  "Vault transaction" label, which implies it cannot alter governance, and the
  action-list disclosure was selected by the caller's `--kind` rather than by
  the on-chain account type - so naming it `--kind activate` skipped it.
- `show` lists a bounded window of the newest proposals and says how many older
  ones it omitted, rather than sizing its work from an unbounded on-chain
  counter.
- The config file is written readable only by its owner.

### Fixed

- Every Squads account read behind a decision or a signer-facing disclosure is
  authenticated: the config-change disclosure, both execute paths, and the
  proposal listings in `show` and the interactive picker.
- Text originating outside the trust boundary has its control characters
  neutralised, so a remote error string cannot reposition the cursor and repaint
  locally derived output before a signing decision.
- A rekey proposal is refused when the endpoint's member set is missing a member
  saved locally, which would otherwise produce a "brick" leaving that member in
  sole control. The disclosure also warns when a config change leaves exactly
  one member able to sign.
- The rent-exemption amount funded from the fee payer is bounded by a locally
  computed ceiling instead of taken from the endpoint.
- `show` reports the feature account's state in both report layouts. One
  unapproved proposal referencing the Squads program used to switch layouts and
  suppress it entirely.
- `show` names networks it could not read and scopes its consistency and
  freeze verdicts to what was actually compared.
- "Permanently frozen" additionally requires the multisig to be autonomous; a
  config authority can restore quorum at any time.
- Account roles in the transaction drill-down are computed at a width that
  cannot wrap, so writable accounts are never displayed as read-only.
- CI verifies the surfpool download against a pinned digest.

## [0.3.1] - 2026-08-10

Hardens the path that decides what a proposal is and what a signer is told it
does. Supersedes 0.3.0, whose transaction classifier labels any decodable config
transaction a rekey and any all-System vault message an activation.

### Changed

- `--yes` no longer authorizes an action the tool cannot vouch for. It aborts on
  an unrecognized proposal, and refuses a config change outright rather than
  resolving the confirmation on the operator's behalf. Recognized activate,
  revoke, and rekey proposals are unaffected.
- `verify` exits non-zero when a check could not be completed. It still reports
  every problem in one run; only the exit code changed.
- An ambiguous `--network` name is an error naming the candidates, instead of
  resolving to whichever endpoint was configured first.
- `--threshold` parses at the on-chain width, so out-of-range values are
  rejected rather than truncated (65537 previously became 1, 65536 became 0).
- An explicit `--threshold` is honoured when the saved configuration is reused,
  instead of being silently discarded.
- Canonical rekeys are labelled as permanently disabling voting, and approving
  or executing one prints the resulting threshold and the number of members able
  to vote afterwards before asking.

### Fixed

- Squads accounts are authenticated, not just decoded: proposal classification,
  the approval-quorum read, the `show --index` detail views, and multisig reads
  require Squads ownership and a record naming the multisig and index being
  read. A multisig is bound to its address through the `create_key` PDA
  derivation, which proves the body was not lifted from a different multisig
  (it does not constrain the member set, threshold, or transaction index). Reads
  behind the config-change disclosure, the execute paths, and the proposal
  listings were not covered; see the next release.
- A failed multisig read no longer defaults the member list to empty. That
  baseline made a config change which only weakens the threshold identical to a
  canonical rekey, so it was certified as one.
- Proposal classification fails closed. A transaction that cannot be read or
  authenticated is refused rather than warned about.
- The parent multisig flow describes a child by what it is on-chain, rather than
  by the kind the caller passed.
- `show` sweeps the endpoint being inspected, so feature state and the rekey
  warning describe the cluster on screen rather than the saved network list.
- `show --index` prints instruction data in full. Truncation cut the owner
  pubkey out of a System `assign`, which is the field distinguishing an
  activation from a hijack.
- Proposal creation asks before sending, matching every other send path.
- Partial multi-network deployments name the networks that succeeded and warn
  about the ones that did not, instead of reporting completion without naming a
  cluster.
- Executing a proposal that loads accounts from address lookup tables reports
  why this tool cannot, instead of failing on-chain.
- Malformed ProgramData is rejected rather than read as an immutable program.
- A confirmation timeout says the transaction may still have landed, and
  creating a proposal warns when the newest one already matches it.
- Saving a voting key no longer drops the other configured networks when
  `--network` was passed.

## [0.3.0] - 2026-07-13

### Added

- `verify` command: checks, across every configured network, that the Squads
  program is the authentic immutable v4 (verified bytecode hash), reports the
  feature gate account state (fresh/pending/activated) and rent exemption,
  lists the multisig owners, threshold, autonomy, and time lock, and flags
  cross-network config drift. Cluster identity is detected from the genesis
  hash rather than the RPC URL.
- Pre-flight checks before feature gate actions: warn and confirm when the
  action does not match the on-chain feature state.
- Non-interactive proposal subcommands: `propose`, `approve`, `reject`,
  `execute`, with `--multisig`, `--kind`, `--index`, `--voting-key`,
  `--keypair`, `--network`, and `--yes` flags.
- Interactive proposal picker: live proposals are listed with what each one
  does (classified from the on-chain transaction shape), status, and vote
  counts; proposals the chosen action can no longer apply to are filtered out.
- Saved voting-key default; session memory for the multisig address; Esc
  returns to the menu instead of exiting.
- Wrong-address errors explain themselves, and pasting a feature gate account
  looks up and names its multisig from transaction history.
- Source-based release process: versions are git tags, installed via
  `cargo install --locked --git ... --tag <version>` or clone-and-build.

### Changed

- Config moved from the current working directory to the per-user OS config
  directory (`~/.config/feature-gate-multisig-tool/config.json` on Linux).
- Solana dependency stack migrated to the Agave 3.x line; the dependency tree
  shrank from 753 to 463 packages. Direct dependencies are pinned exactly.
- `show` validates account ownership before rendering, EOA voting paths
  enforce membership and permissions up front, and `voting_key` must match
  the fee payer in EOA mode.

## [0.2.0]

Initial public iteration: multisig provisioning across networks, interactive
proposal flows (activate/revoke/rekey), parent-multisig voting, and the
surfpool-backed E2E suite.
