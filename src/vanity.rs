//! Search locally for a Squads creation key. Only the derived PDAs are matched.

use crate::output::Output;
use crate::squads::{get_multisig_pda, get_vault_pda};
use clap::Args;
use eyre::{eyre, Result};
use indicatif::{ProgressBar, ProgressStyle};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use std::{num::NonZeroUsize, sync::OnceLock, thread};

#[derive(Args)]
pub(crate) struct VanityArgs {
    #[command(flatten)]
    patterns: Patterns,
    /// Match Base58 patterns without regard to case
    #[arg(long, requires = "vanity_patterns")]
    ignore_case: bool,
    /// Use up to this many search threads (defaults to available CPUs)
    #[arg(long, requires = "vanity_patterns")]
    num_threads: Option<NonZeroUsize>,
}

#[derive(Args)]
#[group(id = "vanity_patterns", multiple = true)]
struct Patterns {
    /// Match the start of the feature gate ID (vault 0)
    #[arg(long, value_name = "PREFIX", value_parser = Pattern::prefix)]
    feature_gate_starts_with: Vec<Pattern>,
    /// Match the end of the feature gate ID
    #[arg(long, value_name = "SUFFIX", value_parser = Pattern::suffix)]
    feature_gate_ends_with: Vec<Pattern>,
    /// Match both ends of the same feature gate ID
    #[arg(long, value_name = "PREFIX:SUFFIX", value_parser = Pattern::both)]
    feature_gate_starts_and_ends_with: Vec<Pattern>,
    /// Match the start of the multisig address
    #[arg(long, value_name = "PREFIX", value_parser = Pattern::prefix)]
    multisig_starts_with: Vec<Pattern>,
    /// Match the end of the multisig address
    #[arg(long, value_name = "SUFFIX", value_parser = Pattern::suffix)]
    multisig_ends_with: Vec<Pattern>,
    /// Match both ends of the same multisig address
    #[arg(long, value_name = "PREFIX:SUFFIX", value_parser = Pattern::both)]
    multisig_starts_and_ends_with: Vec<Pattern>,
}

#[derive(Clone)]
struct Pattern {
    prefix: String,
    suffix: String,
}

impl Pattern {
    fn prefix(s: &str) -> Result<Self, String> {
        Self::new(s, "")
    }

    fn suffix(s: &str) -> Result<Self, String> {
        Self::new("", s)
    }

    fn both(s: &str) -> Result<Self, String> {
        let (prefix, suffix) = s
            .split_once(':')
            .filter(|(p, s)| !p.is_empty() && !s.is_empty())
            .ok_or("expected PREFIX:SUFFIX")?;
        Self::new(prefix, suffix)
    }

    fn new(prefix: &str, suffix: &str) -> Result<Self, String> {
        if prefix.contains(':') || suffix.contains(':') {
            return Err(
                "omit COUNT from solana-keygen patterns. Use ':' only for PREFIX:SUFFIX".into(),
            );
        }
        let len = prefix.len() + suffix.len();
        if !(1..=44).contains(&len) {
            return Err("expected 1 to 44 Base58 characters in total".into());
        }
        if !prefix
            .bytes()
            .chain(suffix.bytes())
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
        {
            return Err("use Base58 characters only (no 0, O, I or l)".into());
        }
        Ok(Self {
            prefix: prefix.into(),
            suffix: suffix.into(),
        })
    }

    fn fits_pubkey(&self, ignore_case: bool) -> bool {
        // Each leading '1' consumes a whole zero byte. Let the SDK encode the
        // largest possible address with that many zero bytes.
        let zeros = self.prefix.bytes().take_while(|&b| b == b'1').count();
        let mut bytes = [u8::MAX; 32];
        if zeros > bytes.len() {
            return false;
        }
        bytes[..zeros].fill(0);
        let max_len = Pubkey::new_from_array(bytes).to_string().len();
        if self.prefix.len() + self.suffix.len() < max_len {
            return true;
        }

        // No room for a gap. Check each possible overlap with the SDK.
        (0..=self.prefix.len().min(self.suffix.len())).any(|overlap| {
            if !self.prefix.ends_with(&self.suffix[..overlap]) {
                return false;
            }
            let candidate = format!("{}{}", self.prefix, &self.suffix[overlap..]);
            if !ignore_case {
                return candidate.parse::<Pubkey>().is_ok();
            }
            // At a fixed digit count, only one end of the Base58 range can
            // overflow or underflow 32 bytes. Try both valid case extremes.
            let smallest = candidate
                .to_ascii_uppercase()
                .replace('I', "i")
                .replace('O', "o");
            let largest = candidate.replace('l', "L");
            smallest.parse::<Pubkey>().is_ok() || largest.parse::<Pubkey>().is_ok()
        })
    }
}

pub(crate) struct Search {
    gate: Vec<Pattern>,
    multisig: Vec<Pattern>,
    ignore_case: bool,
    num_threads: Option<NonZeroUsize>,
}

impl VanityArgs {
    pub(crate) fn into_search(self) -> Result<Search> {
        let Self {
            patterns,
            ignore_case,
            num_threads,
        } = self;
        let mut gate = patterns.feature_gate_starts_with;
        gate.extend(patterns.feature_gate_ends_with);
        gate.extend(patterns.feature_gate_starts_and_ends_with);
        let mut multisig = patterns.multisig_starts_with;
        multisig.extend(patterns.multisig_ends_with);
        multisig.extend(patterns.multisig_starts_and_ends_with);
        for pattern in gate.iter_mut().chain(&mut multisig) {
            if ignore_case {
                pattern.prefix.make_ascii_lowercase();
                pattern.suffix.make_ascii_lowercase();
            }
            if !pattern.fits_pubkey(ignore_case) {
                let value = match (pattern.prefix.as_str(), pattern.suffix.as_str()) {
                    (s, "") | ("", s) => s.to_owned(),
                    (prefix, suffix) => format!("{prefix}:{suffix}"),
                };
                return Err(eyre!(
                    "Vanity pattern '{value}' cannot fit a 32-byte Solana public key"
                ));
            }
        }
        Ok(Search {
            gate,
            multisig,
            ignore_case,
            num_threads,
        })
    }
}

impl Search {
    pub(crate) fn matches(&self, create_key: &Pubkey) -> bool {
        let matches_any = |key: Pubkey, patterns: &[Pattern]| {
            let mut address = key.to_string();
            if self.ignore_case {
                address.make_ascii_lowercase();
            }
            patterns
                .iter()
                .any(|p| address.starts_with(&p.prefix) && address.ends_with(&p.suffix))
        };

        // Check the multisig first so most misses need only one PDA derivation.
        let ms = get_multisig_pda(create_key).0;
        (self.multisig.is_empty() || matches_any(ms, &self.multisig))
            && (self.gate.is_empty() || matches_any(get_vault_pda(&ms, 0).0, &self.gate))
    }

    pub(crate) fn generate(self) -> Result<Keypair> {
        if self.multisig.is_empty() && self.gate.is_empty() {
            return Ok(Keypair::new());
        }
        if !self.multisig.is_empty() && !self.gate.is_empty() {
            Output::warning(
                "Both addresses must match. Two four-character prefixes can take years.",
            );
        }

        let available = thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let threads = self.num_threads.unwrap_or(available).min(available).get();
        Output::info(&format!(
            "Searching locally with {threads} thread(s). Press Ctrl+C to cancel."
        ));
        let progress = ProgressBar::new_spinner().with_style(ProgressStyle::with_template(
            "{spinner} {human_pos} attempts ({per_sec}) [{elapsed_precise}]",
        )?);
        let result = OnceLock::new();
        let worker = || {
            while result.get().is_none() {
                let key = Keypair::new();
                progress.inc(1);
                if self.matches(&key.pubkey()) {
                    let _ = result.set(Ok(key));
                }
            }
        };
        thread::scope(|scope| {
            for _ in 0..threads {
                if let Err(err) = thread::Builder::new().spawn_scoped(scope, worker) {
                    let _ = result.set(Err(eyre!("Failed to start search thread: {err}")));
                    break;
                }
            }
        });
        progress.finish_and_clear();
        result
            .into_inner()
            .ok_or_else(|| eyre!("Vanity search stopped without a result"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Commands};
    use clap::Parser;

    fn parse(args: &[&str]) -> Result<Search> {
        let cli = Cli::try_parse_from(["tool", "create"].into_iter().chain(args.iter().copied()))?;
        let Some(Commands::Create { vanity, .. }) = cli.command else {
            panic!("expected create");
        };
        vanity.into_search()
    }

    fn accepts(args: &[&str]) -> bool {
        // This create key derives multisig EL91…j1pT and vault 0 7W2k…HAAP.
        let key = Pubkey::new_from_array([7; 32]);
        parse(args).unwrap().matches(&key)
    }

    #[test]
    fn generate_without_patterns_returns_a_fresh_key() {
        let first = parse(&[]).unwrap().generate().unwrap();
        let second = parse(&[]).unwrap().generate().unwrap();
        assert_ne!(first.pubkey(), second.pubkey());
    }

    #[test]
    fn threaded_search_returns_a_key_matching_both_addresses() {
        let args = parse(&[
            "--multisig-starts-with",
            "A",
            "--feature-gate-starts-with",
            "B",
            "--num-threads",
            "2",
        ])
        .unwrap();
        let key = args.generate().unwrap();
        let multisig = get_multisig_pda(&key.pubkey()).0;
        let gate = get_vault_pda(&multisig, 0).0;
        assert!(multisig.to_string().starts_with('A'));
        assert!(gate.to_string().starts_with('B'));
    }

    #[test]
    fn reject_patterns_that_cannot_fit_a_pubkey() {
        let prefix = "--feature-gate-starts-with";
        let both = "--multisig-starts-and-ends-with";
        assert!(parse(&[prefix, &"1".repeat(33)]).is_err());
        assert!(parse(&[prefix, &format!("{}A", "1".repeat(32))]).is_err());
        assert!(parse(&[prefix, &"z".repeat(44)]).is_err());
        assert!(parse(&["--multisig-ends-with", &"z".repeat(44)]).is_err());
        assert!(parse(&["--multisig-ends-with", &"1".repeat(44)]).is_err());
        assert!(parse(&[both, &format!("A:{}", "B".repeat(44))]).is_err());
        assert!(parse(&[both, &format!("z:{}", "B".repeat(43))]).is_err());
        assert!(parse(&[both, &format!("z:{}", "z".repeat(43))]).is_ok());
        assert!(parse(&[prefix, "txv1"]).is_ok());
        assert!(parse(&[prefix, &"1".repeat(32)]).is_ok());
        assert!(parse(&[prefix, &Pubkey::new_from_array([255; 32]).to_string()]).is_ok());
        assert!(parse(&[prefix, &"a".repeat(44)]).is_err());
        assert!(parse(&[prefix, &"a".repeat(44), "--ignore-case"]).is_ok());
        assert!(parse(&[prefix, &"i".repeat(44), "--ignore-case"]).is_err());
        assert!(parse(&[prefix, "l", "--ignore-case"]).is_err());
    }

    #[test]
    fn keygen_count_errors_explain_what_to_omit() {
        for (flag, value) in [
            ("--feature-gate-starts-with", "Feat:1"),
            ("--multisig-ends-with", "za:2"),
            ("--multisig-starts-and-ends-with", "An:za:1"),
        ] {
            let error = parse(&[flag, value]).err().unwrap();
            assert!(error.to_string().contains("omit COUNT"), "{error}");
        }
        assert!(parse(&["--multisig-starts-and-ends-with", "An:1"]).is_ok());
    }

    #[test]
    fn filters_apply_to_the_correct_derived_address() {
        assert!(accepts(&[]));
        assert!(accepts(&["--feature-gate-starts-with", "7W2k"]));
        assert!(accepts(&["--multisig-ends-with", "j1pT"]));
        assert!(accepts(&[
            "--feature-gate-starts-and-ends-with",
            "7W:AP",
            "--multisig-starts-and-ends-with",
            "EL:pT"
        ]));
        assert!(!accepts(&["--feature-gate-starts-with", "EL"]));
        assert!(!accepts(&["--multisig-starts-with", "7W"]));
        assert!(!accepts(&[
            "--multisig-starts-with",
            "EL",
            "--feature-gate-ends-with",
            "zz"
        ]));
        assert!(!accepts(&[
            "--feature-gate-ends-with",
            "AP",
            "--multisig-starts-with",
            "zz"
        ]));
    }

    #[test]
    fn alternatives_and_combined_patterns_are_distinct() {
        assert!(accepts(&[
            "--feature-gate-starts-with",
            "zz",
            "--feature-gate-ends-with",
            "AP"
        ]));
        assert!(accepts(&[
            "--multisig-starts-with",
            "zz",
            "--multisig-starts-with",
            "EL"
        ]));
        assert!(!accepts(&["--feature-gate-starts-and-ends-with", "zz:AP"]));
        assert!(!accepts(&["--multisig-starts-and-ends-with", "EL:zz"]));
        assert!(!accepts(&["--feature-gate-starts-and-ends-with", "7w:ap"]));
        assert!(accepts(&[
            "--ignore-case",
            "--feature-gate-starts-and-ends-with",
            "7w:ap",
            "--multisig-ends-with",
            "PT"
        ]));
    }

    #[test]
    fn reject_invalid_patterns_and_unused_modifiers_at_parse_time() {
        for value in ["", "0", "O", "I", "l", "A B", "é", "a:1", &"a".repeat(45)] {
            assert!(
                parse(&["--multisig-starts-with", value]).is_err(),
                "{value}"
            );
        }
        for value in ["", "x", ":B", "A:", "A:B:1"] {
            assert!(
                parse(&["--feature-gate-starts-and-ends-with", value]).is_err(),
                "{value}"
            );
        }
        assert!(parse(&["--ignore-case"]).is_err());
        assert!(parse(&["--num-threads", "1"]).is_err());
        assert!(parse(&["--multisig-ends-with", "X", "--num-threads", "0"]).is_err());
    }
}
