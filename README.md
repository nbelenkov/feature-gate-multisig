# Feature Gate Multisig Tool

Manage Solana feature gates and upgrade existing programs with Squads multisigs.

## Installation

The tool is distributed as source: you build the exact code you reviewed, and
`--locked` builds use the committed lockfile, which pins every dependency by
version and checksum.

Requires a Rust toolchain ([rustup](https://rustup.rs)), and `libudev-dev` +
`pkg-config` on Linux (for hardware-wallet support).

The CLI signs Solana v1 transactions only. Confirm that your RPC and signer
support v1 before switching. Pending Squads proposals keep their addresses,
indices and votes.

To check hardware-wallet support in your build: any command against a
`usb://ledger` fee payer with no device plugged in must fail with "no device
found", not "hidapi crate compilation disabled" (Ledger signing cannot work in
that build).

Install a released version:

```bash
cargo install --locked --git https://github.com/nbelenkov/feature-gate-multisig --tag <version>
```

Or clone and build:

```bash
git clone https://github.com/nbelenkov/feature-gate-multisig.git
cd feature-gate-multisig
git checkout <version>   # pick a release tag; omit for the development branch
cargo build --release --locked
```

Binary: `./target/release/feature-gate-multisig-tool`

Releases are announced as git tags; see [CHANGELOG.md](CHANGELOG.md) for what
each version contains.

## Quick Start

```bash
# Interactive mode (recommended)
feature-gate-multisig-tool

# Direct commands
feature-gate-multisig-tool create --keypair ~/.config/solana/id.json
feature-gate-multisig-tool show <MULTISIG_ADDRESS>
feature-gate-multisig-tool config
```

## Commands

| Command | Description |
|---------|-------------|
| `create` | Create a new feature gate multisig with an activation proposal |
| `show <address>` | Display multisig details, members, and proposal status |
| `verify <address>` | Check program authenticity, feature state and owners on every configured network |
| `propose` / `approve` / `reject` / `execute` | Create or act on a proposal |
| `check-signer` | Confirm a keypair (including `usb://ledger`) can act on a multisig; signs nothing |
| `config` | Show saved configuration |
| `interactive` | Launch interactive menu (default) |

### Choose a vanity address

Use `create` to match the feature gate ID (vault 0), the multisig address,
or both. Start with short patterns. Each extra character can make the search
much slower, especially when matching both addresses.

```bash
feature-gate-multisig-tool create --feature-gate-starts-with Feat
feature-gate-multisig-tool create --multisig-starts-and-ends-with An:za
feature-gate-multisig-tool create --feature-gate-starts-with Fe --multisig-starts-with An
```

| Match | Feature gate ID | Multisig address |
|---|---|---|
| Prefix | `--feature-gate-starts-with` | `--multisig-starts-with` |
| Suffix | `--feature-gate-ends-with` | `--multisig-ends-with` |
| Both ends (`PREFIX:SUFFIX`) | `--feature-gate-starts-and-ends-with` | `--multisig-starts-and-ends-with` |

Patterns use Base58 and are case-sensitive unless you pass `--ignore-case`.
Multiple patterns for the same address are alternatives. When you specify
both addresses, each must match one of its patterns. Omit the count used by
`solana-keygen grind`. The search stops at the first matching pair.

The search runs locally. Use `--num-threads N` to limit CPU usage or Ctrl+C
to cancel. All networks in the same run share the matching addresses.
Always verify the full addresses before signing.

### Reuse addresses across runs

By default, `create` keeps the creation key in memory and generates new
addresses each run. To keep the addresses, use a dedicated Solana keypair
file in a private directory. Anyone with this file can create the multisig
on a cluster where it does not yet exist. Keep it separate from the fee
payer and member keys.

```bash
feature-gate-multisig-tool create --create-keypair ~/.config/solana/gate.json --feature-gate-starts-with Fe
feature-gate-multisig-tool create --create-keypair ~/.config/solana/gate.json
```

If the file is missing, the CLI saves the key before deployment. **Check
the path on retries.** A typo can generate new addresses. An existing file
must match any supplied vanity patterns. The CLI never overwrites it.
On Unix, the file must be accessible only to its owner (`chmod 600`).

Select all clusters before signing. `create` checks existing multisigs and
requires a fee payer balance of at least 0.05 SOL on each cluster that needs
a new deployment. A governance mismatch or failed balance check stops the
whole run before signing.

`create` skips matching deployments after checking activation proposal #1
and vault funding. It reports partial deployments without changing them.
If a cluster is unreachable during the multisig check, the CLI continues
on other clusters only when you supplied `--create-keypair`. Any failed
cluster gives a non-zero exit code. Check on-chain state before retrying.

The Initiate-only setup key remains temporary. Deploying to a new cluster
in a later run gives it a different setup member. `create` allows this
difference. `show` reports it and `verify` exits non-zero when comparing
those clusters.

### Before an activation: check every signer

```bash
feature-gate-multisig-tool check-signer --keypair usb://ledger --multisig "$MULTISIG"
```

Resolves the key (device present and unlocked; signs nothing) and reports
whether it is a voting member of the multisig. Non-zero exit means that signer
cannot act: wrong device, derivation path, or multisig, or a build without
hardware-wallet support. Run it days ahead, not at the first signature.

### Scripting

`verify` exits non-zero when a check fails **or** cannot be completed, so it can
gate a runbook:

```bash
feature-gate-multisig-tool verify "$MULTISIG" && \
  feature-gate-multisig-tool approve --multisig "$MULTISIG" --kind activate --index 1 --yes
```

It still reports every problem in one run rather than stopping at the first.
A non-zero exit means the multisig has not been shown to be correct - not
necessarily that it is malicious; an unreachable network fails the same way.

`verify` fails when the multisig is not autonomous, has been rekeyed
(permanently frozen), or its voting members differ from the expected set:
`KNOWN_SIGNERS` when vendored into the build, otherwise the `members` list in
your config. With neither it says so, and fails on mainnet. Keep config
`members` equal to the agreed signer set and `verify` catches a swapped, added,
or removed owner.

`--yes` keeps the signing summary visible and takes the default answer at
each prompt. Rekeying a multisig requires explicit confirmation.

If the CLI can authenticate a Squads transaction but cannot verify its action,
you can only reject it. Use the interactive **Reject** option to review the
multisig and proposal index without supplying a feature type. The CLI refuses
even a rejection if it cannot authenticate the transaction or proposal.

## Program upgrades

Use an existing Squads multisig. Its vault 0 must hold both the program
upgrade authority and the buffer authority. Upload the binary with
`solana program write-buffer`. Check the vault address with `show` before
transferring buffer authority with `solana program set-buffer-authority`.

Obtain the expected program ID and program hash independently of the proposal.
On a trusted build machine, run the following command on the reviewed release.

```bash
solana-verify get-executable-hash "$RELEASE_SO"
```

Take the printed digest to the signing device as `SHA256`. The CLI follows
`solana-verify` and ignores trailing zero bytes when hashing the buffer and
the deployed program. A raw `sha256sum` checksum can differ.

```bash
feature-gate-multisig-tool propose --kind upgrade --multisig "$MULTISIG" \
  --program-id "$PROGRAM_ID" --buffer "$BUFFER" --sha256 "$SHA256"

# Use the proposal index reported by show. Execute once the threshold is met.
feature-gate-multisig-tool approve --kind upgrade --multisig "$MULTISIG" \
  --program-id "$PROGRAM_ID" --index "$INDEX" --sha256 "$SHA256"

feature-gate-multisig-tool execute --kind upgrade --multisig "$MULTISIG" \
  --program-id "$PROGRAM_ID" --index "$INDEX" --sha256 "$SHA256"
```

For a parent vote, add `--voting-key "$PARENT"` to the child command.
To resume, use the **parent** multisig and its proposal index with your own
voting key. Keep the same program ID and digest. The original proposer must
execute the parent transaction that creates the child proposal to pay rent.
Any authorized executor can finish the subsequent votes and execution.

Upgrades require explicit confirmation and refuse `--yes`. Rejection and
parent votes that only authorize rejection work without a hash, even if the
buffer is gone.

```bash
feature-gate-multisig-tool reject --kind upgrade --multisig "$MULTISIG" \
  --program-id "$PROGRAM_ID" --index "$INDEX"
```

The CLI rechecks the live buffer through your RPC just before signing the
execution transaction. The
[loader-v3 upgrade](https://solana.com/developers/docs/core/programs/program-deployment)
instruction names the buffer by address. It cannot enforce the digest on chain.
Use a trusted RPC and keep the buffer unchanged through execution. Excess
rent goes to vault 0.

After the upgrade transaction confirms, the CLI checks that the deployed
program hash matches `--sha256`, vault 0 still holds authority, and the
deployment slot matches the transaction slot. It allows a lagging RPC
30 seconds to catch up.

If confirmation times out, the upgrade may still land and the CLI skips
deployment verification. Check the printed signature before retrying.
If deployment verification fails, the upgrade has already executed.
In either case, once you confirm execution, compare the deployed hash
with `$SHA256` on the same cluster.

```bash
solana-verify get-program-hash --url "$RPC_URL" "$PROGRAM_ID"
```

## Interactive Mode

> **See [docs/WORKFLOWS.md](docs/WORKFLOWS.md) for detailed step-by-step examples.**

The interactive menu provides:
- **Create new feature gate multisig** - guided setup with member collection
- **Show multisig details** - inspect a Squads multisig and its proposals
- **Verify feature gate multisig** - check a feature gate across networks
- **Proposal Actions (Create/Approve/Reject/Execute)** - act on proposals
- **Show configuration** - view saved settings

### Proposal Actions

Choose **Create** to select an action.

| Type | Effect |
|---|---|
| Upgrade Program | deploy a prepared loader-v3 buffer to an existing program |
| Activate Feature Gate | queue a feature for activation at the next epoch boundary |
| Revoke Feature Gate | close a **pending** activation and burn its lamports to the incinerator |
| Rekey Multisig | **irreversible**: replaces every member with an unsignable dummy and sets threshold 1, so no proposal can ever pass again |

Approve, Reject and Execute act on existing proposals. The interactive picker
reads the action from the on-chain transaction. The CLI subcommands require
`--kind` and check it against recognized actions. For unsupported actions,
the CLI warns that it cannot verify the supplied type and requires explicit
confirmation of the rejection.

## Proposal Structure

The feature gate `create` command generates one proposal automatically.

| Index | Type | Purpose |
|-------|------|---------|
| 1 | Vault Transaction | Feature Activation |

**Note**: Activating or revoking a feature gate does not change the multisig threshold.

`create` also adds a throwaway contributor member with Initiate-only permission,
generated on the fly and never saved. Its key is discarded, so that member can
never act again and a "2 member" multisig reports 3 members.

Revocation only works while the feature is **Pending**. Once the runtime stamps
`activated_at` at an epoch boundary it is permanent, and the program rejects the
instruction with `FeatureGateError::FeatureAlreadyActivated`.

Revocation proposals are **not** pre-created. If you need to revoke a feature, create a new revocation proposal using "Proposal Actions" → "Revoke Feature Gate" → "Create". See [Emergency Revocation workflow](docs/WORKFLOWS.md#4-emergency-revocation) for details.

## Parent → Child Multisig Voting

For programmatic voting from a parent multisig:

> **Important**: Add the parent's **vault PDA** (not multisig address) as a member of the child multisig with Vote/Execute permissions.

The **fee payer keypair** must be a member of the parent multisig. Initiate is
enough to create the parent proposal, which is all the tool checks up front,
but approving needs Vote and executing needs Execute, so in practice give it
all three. Here `voting_key` and the fee payer are deliberately *different*:
pass the parent multisig as `--voting-key` and sign with your own key.

The parent multisig address cannot sign during CPI - only the vault PDA can be
signed for using PDA seeds. That PDA is off-curve, so no private key exists for
it; the Squads program signs as it once a parent proposal passes.

```
Parent vault PDA = get_vault_pda(parent_multisig, 0)
```

The tool detects the mode automatically: if `--voting-key` resolves to a Squads
multisig account, it takes the parent path.

**Each child action costs three parent transactions** - create the parent
proposal, approve it, execute it - and only the execute reaches the child. So one
activation is six, and a revoke drill is fifteen. The CLI prompts for all three
in sequence; interrupting between them leaves a half-finished parent proposal
and the child untouched.

To act on an existing parent proposal, use the parent's address and proposal
index with the child's `--kind`. Check both multisig addresses and proposal
indices before confirming. These commands require explicit confirmation and
abort under `--yes`.

For an unsupported child action, use the interactive menu. Parent members
can approve and execute a verified vote to **reject** that child proposal.
This authorizes only the rejection. The CLI supports two multisig levels.

The CLI will display the required PDA if misconfigured. See [Parent Multisig Voting workflow](docs/WORKFLOWS.md#3-activating-a-feature-parent-multisig-voting) for detailed steps.

## Configuration

Stored in your OS config directory (for example `~/.config/feature-gate-multisig-tool/config.json` on Linux, `~/Library/Application Support/feature-gate-multisig-tool/config.json` on macOS). Run `feature-gate-multisig-tool config` to print the exact path:

```json
{
  "threshold": 2,
  "members": ["<pubkey1>", "<pubkey2>"],
  "networks": ["https://api.devnet.solana.com"],
  "fee_payer_path": "usb://ledger",
  "voting_key": "<pubkey1>"
}
```

| Field | Description |
|-------|-------------|
| `threshold` | Required signatures |
| `members` | Saved member public keys |
| `networks` | RPC endpoints for deployment |
| `fee_payer_path` | Keypair path (file, `usb://ledger` or `usb://keystone`) |
| `voting_key` | Default voting identity: your own key, or a parent multisig |

**Voting as yourself: `voting_key` and `fee_payer_path` must be the same key.**
Only the fee-payer keypair is loaded, and the voting key has to sign, so a
mismatch fails fast rather than producing an unsignable transaction:

```
Error: In EOA mode, voting_key must match fee_payer.
```

That rule inverts when voting through a parent multisig; see below.

## Network Support

- Mainnet: `https://api.mainnet-beta.solana.com`
- Devnet: `https://api.devnet.solana.com`
- Testnet: `https://api.testnet.solana.com`
- Custom RPC endpoints supported

The cluster is identified by its **genesis hash**, and mainnet gets the strict
checks. A forked-mainnet staging cluster reports mainnet's genesis hash by
design, so neither this tool nor a hardware-wallet screen can tell the two
apart. When rehearsing against a fork, put **only** the staging RPC in
`networks`: a member with mainnet still in the list who picks the wrong entry
signs a real mainnet transaction with real keys.

## Testing

The e2e harness auto-answers prompts via `E2E_TEST_MODE`, which only exists
behind the `e2e-harness` cargo feature and is **compiled out of release
builds**. `make test-surfpool` enables it; such builds print a warning banner
on every run.

```bash
# Unit tests
cargo test

# E2E tests (requires surfpool)
make test-surfpool
```

Use the [Surfpool release pinned in CI](.github/workflows/ci.yml). The upgrade
tests use the associated token program bundled with that release as the
upgrade binary and check its SHA-256.

## License

MIT - see [LICENSE](LICENSE)
