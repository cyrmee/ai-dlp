//! Fake secrets and personal data, built at run time from a seed.
//!
//! No secret-shaped value is ever written in this repository: each value is assembled
//! here from short pieces and random characters, so the same seed gives the same value
//! on every run and every machine, and gitleaks finds nothing in the source.

/// A deterministic generator (splitmix64).
#[derive(Clone, Debug)]
pub struct Gen {
    state: u64,
}

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl Gen {
    pub fn new(seed: u64) -> Gen {
        Gen {
            state: seed ^ 0x005e_ed0f_a1d1_5c0d,
        }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick(&mut self, set: &[u8], n: usize) -> String {
        (0..n).map(|_| set[self.below(set.len())] as char).collect()
    }

    /// Random characters from `set`, with at least 8 distinct ones (real keys are not
    /// "AAAA...": scanners skip low-entropy values).
    fn varied(&mut self, set: &[u8], n: usize) -> String {
        loop {
            let s = self.pick(set, n);
            let mut seen: Vec<char> = s.chars().collect();
            seen.sort_unstable();
            seen.dedup();
            if seen.len() >= 8.min(n) {
                return s;
            }
        }
    }

    /// An AWS access key id: the access-key prefix and 16 base32 characters. The gitleaks rule
    /// takes no key of less than 3 bits a character, which one in 4,000 would be.
    pub fn aws_key(&mut self) -> String {
        let prefix = ["AK", "IA"].concat();
        loop {
            let key = format!("{prefix}{}", self.varied(BASE32, 16));
            if entropy(&key) > 3.0 {
                return key;
            }
        }
    }

    /// A GitHub personal access token: the classic-token prefix and 36 letters and digits.
    pub fn github_token(&mut self) -> String {
        let prefix = ["gh", "p_"].concat();
        let alnum = [UPPER, LOWER, DIGITS].concat();
        format!("{prefix}{}", self.varied(&alnum, 36))
    }

    /// A strong password, 16 characters of letters, digits and symbols.
    fn password(&mut self) -> String {
        let mut p = String::new();
        p += &self.pick(UPPER, 3);
        p += &self.pick(LOWER, 5);
        p += &self.pick(DIGITS, 3);
        p += &self.pick(b"!#%*+-_", 2);
        p += &self.pick(LOWER, 3);
        p
    }

    /// A config-style assignment line: `<name> = <strong password>`.
    pub fn password_line(&mut self) -> String {
        let name = ["pass", "word"].concat();
        format!("{name} = {}", self.password())
    }

    /// A database URL with a user and password in it.
    pub fn url_with_password(&mut self) -> String {
        let scheme = ["post", "gres"].concat();
        let user = self.random_word(6);
        let host = format!("db.{}.internal", self.random_word(7));
        format!(
            "{scheme}://{user}:{}@{host}:5432/{}",
            self.password(),
            self.random_word(5)
        )
    }

    /// A Fayda FIN: 12 digits whose last is the Verhoeff check digit of the first 11.
    pub fn fayda_fin(&mut self) -> String {
        loop {
            let mut digits = self.pick(&DIGITS[1..], 1);
            digits += &self.pick(DIGITS, 10);
            digits.push(verhoeff_check_digit(&digits));
            let mut distinct: Vec<char> = digits.chars().collect();
            distinct.sort_unstable();
            distinct.dedup();
            if distinct.len() >= 5 {
                return digits;
            }
        }
    }

    /// An email address at a made-up (not example/test) domain.
    pub fn email(&mut self) -> String {
        let (first, last, domain) = (
            self.random_word(5),
            self.random_word(7),
            self.random_word(6),
        );
        format!("{first}.{last}@{domain}mail.com")
    }

    /// An Ethiopian mobile number in international form: +251 9 and eight digits.
    pub fn et_phone(&mut self) -> String {
        let country = ["+2", "51"].concat();
        format!("{country}9{}", self.varied(DIGITS, 8))
    }

    /// `n` random lowercase letters.
    pub fn random_word(&mut self, n: usize) -> String {
        self.pick(LOWER, n)
    }
}

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 8, 7, 6, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const VERHOEFF_INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// The digit that makes `digits` + it pass the Verhoeff check.
pub fn verhoeff_check_digit(digits: &str) -> char {
    let mut c = 0u8;
    for (i, ch) in digits.bytes().rev().enumerate() {
        c = VERHOEFF_D[c as usize][VERHOEFF_P[(i + 1) % 8][(ch - b'0') as usize] as usize];
    }
    (b'0' + VERHOEFF_INV[c as usize]) as char
}

/// Whether `digits` passes the Verhoeff check.
pub fn verhoeff_ok(digits: &str) -> bool {
    let mut c = 0u8;
    for (i, ch) in digits.bytes().rev().enumerate() {
        c = VERHOEFF_D[c as usize][VERHOEFF_P[i % 8][(ch - b'0') as usize] as usize];
    }
    c == 0
}

/// Shannon entropy, in bits a character, as gitleaks counts it.
pub fn entropy(text: &str) -> f64 {
    let share = |c: char| text.matches(c).count() as f64 / text.len() as f64;
    let mut seen: Vec<char> = text.chars().collect();
    seen.sort_unstable();
    seen.dedup();
    seen.into_iter().map(|c| -share(c) * share(c).log2()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_values() {
        assert_eq!(Gen::new(3).aws_key(), Gen::new(3).aws_key());
        assert_ne!(Gen::new(3).aws_key(), Gen::new(4).aws_key());
    }

    #[test]
    fn shapes() {
        let mut g = Gen::new(9);
        let key = g.aws_key();
        assert_eq!(key.len(), 20);
        assert!(key[4..].bytes().all(|b| BASE32.contains(&b)));
        assert_eq!(g.github_token().len(), 40);
        let fin = g.fayda_fin();
        assert_eq!(fin.len(), 12);
        assert!(verhoeff_ok(&fin));
        // A known Verhoeff example: 236 gets check digit 3.
        assert_eq!(verhoeff_check_digit("236"), '3');
        assert!(!verhoeff_ok("2364"));
        assert_eq!(g.et_phone().len(), 13);
        assert!(g.email().contains('@'));
        assert_eq!(g.random_word(7).len(), 7);
        assert!(g.url_with_password().contains(":5432/"));
        assert!(g.password_line().contains(" = "));
    }
}
