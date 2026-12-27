use rand::{distributions::Alphanumeric, seq::SliceRandom, Rng};
use serde::Serialize;

const FIRST_NAMES: &[&str] = &[
    "Aarav", "Maya", "Noah", "Priya", "Liam", "Sana", "Ethan", "Nadia", "Lucas", "Riya",
    "Owen", "Tara", "Caleb", "Ananya", "Miles", "Elena", "Jack", "Zara", "Leo", "Kiran",
];

const LAST_NAMES: &[&str] = &[
    "Patel", "Chen", "Rivera", "Brooks", "Singh", "Miller", "Diaz", "Kapoor", "Hayes", "Kim",
];

#[derive(Clone, Debug, Serialize)]
pub struct GeneratedDecoyUser {
    pub full_name: String,
    pub email: String,
    pub role: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct GeneratedDecoys {
    pub users: Vec<GeneratedDecoyUser>,
    pub api_key: String,
}

/// Generates realistic synthetic decoy users and 1 decoy API key (zero real personal data).
pub fn generate_decoys(email_domain: &str, user_count: usize, key_prefix: &str) -> GeneratedDecoys {
    let mut rng = rand::thread_rng();
    let domain = if email_domain.trim().is_empty() {
        "demo.example"
    } else {
        email_domain.trim()
    };

    let count = user_count.min(20);
    let mut users = Vec::with_capacity(count);
    for _ in 0..count {
        let first = *FIRST_NAMES.choose(&mut rng).unwrap_or(&"Maya");
        let last = *LAST_NAMES.choose(&mut rng).unwrap_or(&"Patel");
        let number: u16 = rng.gen_range(10..999);
        users.push(GeneratedDecoyUser {
            full_name: format!("{first} {last}"),
            email: format!("{}.{}.{}@{}", first.to_lowercase(), last.to_lowercase(), number, domain),
            role: "member",
        });
    }

    let suffix: String = (&mut rng)
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();
    let api_key = format!("{}{}", key_prefix.trim(), suffix);

    GeneratedDecoys { users, api_key }
}
