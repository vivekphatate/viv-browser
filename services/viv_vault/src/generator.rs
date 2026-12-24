//! Unbiased password generator and basic strength evaluator for `viv_vault`.

use crate::entropy::EntropySource;
use viv_common_rs::{ErrorCode, SecretBytes, VivError, VivResult};
use zeroize::Zeroizing;

/// Minimum allowed generated password length.
pub const MIN_GENERATED_LEN: usize = 8;

/// Maximum allowed generated password length.
pub const MAX_GENERATED_LEN: usize = 128;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:;,.?/~";

const COMMON_WEAK_SUBSTRINGS: &[&str] = &[
    "password", "qwerty", "123456", "letmein", "admin", "welcome", "iloveyou", "monkey",
];

/// Character-class and length options for [`generate_password`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordGenOptions {
    /// Target length in ASCII bytes (`MIN_GENERATED_LEN..=MAX_GENERATED_LEN`).
    pub length: usize,
    /// Include ASCII lowercase letters (`a-z`).
    pub lowercase: bool,
    /// Include ASCII uppercase letters (`A-Z`).
    pub uppercase: bool,
    /// Include ASCII digits (`0-9`).
    pub digits: bool,
    /// Include printable ASCII symbols.
    pub symbols: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

impl PasswordGenOptions {
    /// Validates length bounds and ensures at least one character class is enabled.
    pub fn validate(&self) -> VivResult<()> {
        if !(MIN_GENERATED_LEN..=MAX_GENERATED_LEN).contains(&self.length) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                format!(
                    "password length must be between {MIN_GENERATED_LEN} and {MAX_GENERATED_LEN}"
                ),
            )
            .with_field("length"));
        }
        if !(self.lowercase || self.uppercase || self.digits || self.symbols) {
            return Err(VivError::new(
                ErrorCode::InvalidInput,
                "at least one character class must be enabled",
            )
            .with_field("charset"));
        }
        Ok(())
    }
}

/// Generates a random password using unbiased rejection sampling from `entropy`.
///
/// Guarantees at least one character from each enabled class and shuffles the result
/// with Fisher-Yates. Returns a zeroized [`SecretBytes`] buffer.
pub fn generate_password(
    options: &PasswordGenOptions,
    entropy: &mut dyn EntropySource,
) -> VivResult<SecretBytes> {
    options.validate()?;

    let mut enabled_sets: Vec<&[u8]> = Vec::with_capacity(4);
    let mut pool: Vec<u8> = Vec::with_capacity(96);
    if options.lowercase {
        enabled_sets.push(LOWERCASE);
        pool.extend_from_slice(LOWERCASE);
    }
    if options.uppercase {
        enabled_sets.push(UPPERCASE);
        pool.extend_from_slice(UPPERCASE);
    }
    if options.digits {
        enabled_sets.push(DIGITS);
        pool.extend_from_slice(DIGITS);
    }
    if options.symbols {
        enabled_sets.push(SYMBOLS);
        pool.extend_from_slice(SYMBOLS);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(options.length));

    // Guarantee at least one character from each enabled class.
    for set in &enabled_sets {
        let idx = random_index_unbiased(set.len(), entropy)?;
        out.push(set[idx]);
    }

    // Fill remaining positions uniformly from the combined pool.
    while out.len() < options.length {
        let idx = random_index_unbiased(pool.len(), entropy)?;
        out.push(pool[idx]);
    }

    // Fisher-Yates shuffle so guaranteed class characters are evenly distributed.
    for i in (1..out.len()).rev() {
        let j = random_index_unbiased(i + 1, entropy)?;
        out.swap(i, j);
    }

    Ok(SecretBytes::new(std::mem::take(&mut *out)))
}

/// Qualitative strength tier returned by [`evaluate_password_strength`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrengthLabel {
    /// Extremely weak or trivial password.
    VeryWeak,
    /// Below recommended strength.
    Weak,
    /// Moderate strength.
    Fair,
    /// Strong password suitable for typical accounts.
    Strong,
    /// High-entropy password.
    VeryStrong,
}

/// Strength evaluation result without echoing or storing the evaluated password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordStrength {
    /// Numeric score from `0` (very weak) to `4` (very strong).
    pub score: u8,
    /// Approximate pool-based entropy estimate in bits after basic penalties.
    pub estimated_entropy_bits: u32,
    /// Human-readable strength tier.
    pub label: StrengthLabel,
    /// Static improvement hints (never includes password substrings).
    pub feedback: Vec<&'static str>,
}

/// Evaluates basic password strength locally without logging or retaining secret material.
pub fn evaluate_password_strength(password: &SecretBytes) -> PasswordStrength {
    password.expose(|bytes| {
        if bytes.is_empty() {
            return PasswordStrength {
                score: 0,
                estimated_entropy_bits: 0,
                label: StrengthLabel::VeryWeak,
                feedback: vec!["Password cannot be empty."],
            };
        }

        let mut has_lower = false;
        let mut has_upper = false;
        let mut has_digit = false;
        let mut has_symbol = false;
        let mut has_other = false;

        let mut max_run = 1usize;
        let mut current_run = 1usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b.is_ascii_lowercase() {
                has_lower = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            } else if b.is_ascii_digit() {
                has_digit = true;
            } else if b.is_ascii_graphic() {
                has_symbol = true;
            } else {
                has_other = true;
            }
            if i > 0 {
                if bytes[i] == bytes[i - 1] {
                    current_run += 1;
                    if current_run > max_run {
                        max_run = current_run;
                    }
                } else {
                    current_run = 1;
                }
            }
        }

        let mut pool_size = 0usize;
        if has_lower {
            pool_size += 26;
        }
        if has_upper {
            pool_size += 26;
        }
        if has_digit {
            pool_size += 10;
        }
        if has_symbol {
            pool_size += 32;
        }
        if has_other {
            pool_size += 32;
        }
        if pool_size == 0 {
            pool_size = 1;
        }

        let bits_per_char = (pool_size as f64).log2();
        let mut est_bits = (bytes.len() as f64 * bits_per_char).floor() as u32;
        let mut feedback = Vec::new();

        if bytes.len() < 12 {
            feedback.push("Use at least 12 characters.");
        }
        if !(has_lower && has_upper) {
            feedback.push("Mix uppercase and lowercase letters.");
        }
        if !has_digit {
            feedback.push("Add digits to expand the character pool.");
        }
        if !has_symbol {
            feedback.push("Add symbols to expand the character pool.");
        }
        if max_run >= 3 {
            est_bits = est_bits.saturating_sub(12);
            feedback.push("Avoid repeating the same character consecutively.");
        }

        if let Ok(text) = std::str::from_utf8(bytes) {
            let lower = zeroizing_string_lower(text);
            if COMMON_WEAK_SUBSTRINGS
                .iter()
                .any(|weak| lower.0.contains(weak))
            {
                est_bits = est_bits.saturating_sub(24);
                feedback.push("Avoid common words or keyboard patterns.");
            }
        }

        let (score, label) = match est_bits {
            0..=27 => (0, StrengthLabel::VeryWeak),
            28..=44 => (1, StrengthLabel::Weak),
            45..=59 => (2, StrengthLabel::Fair),
            60..=89 => (3, StrengthLabel::Strong),
            _ => (4, StrengthLabel::VeryStrong),
        };

        PasswordStrength {
            score,
            estimated_entropy_bits: est_bits,
            label,
            feedback,
        }
    })
}

struct ZeroizingString(String);

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

fn zeroizing_string_lower(text: &str) -> ZeroizingString {
    ZeroizingString(text.to_ascii_lowercase())
}

/// Samples a uniform index in `0..upper` using rejection sampling (zero modulo bias).
fn random_index_unbiased(upper: usize, entropy: &mut dyn EntropySource) -> VivResult<usize> {
    if upper == 0 {
        return Err(VivError::new(
            ErrorCode::InvalidInput,
            "random sampling range must be non-zero",
        ));
    }
    if upper == 1 {
        return Ok(0);
    }
    let limit = usize::MAX - (usize::MAX % upper);
    let mut buf = [0u8; std::mem::size_of::<usize>()];
    loop {
        entropy.fill_bytes(&mut buf)?;
        let value = usize::from_le_bytes(buf);
        if value < limit {
            return Ok(value % upper);
        }
    }
}
