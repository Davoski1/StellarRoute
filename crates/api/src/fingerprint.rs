use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub struct HopFingerprint<'a> {
    pub from_asset: &'a str,
    pub to_asset: &'a str,
    pub source: &'a str,
}

/// Generate a signature string for a quote using HMAC-SHA256
pub fn generate_quote_signature(
    secret: &[u8; 32],
    amount_in: &str,
    total: &str,
    slippage_bps: u32,
    path: &[HopFingerprint],
    expires_at: i64,
) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");

    mac.update(amount_in.as_bytes());
    mac.update(b"|");
    mac.update(total.as_bytes());
    mac.update(b"|");
    mac.update(slippage_bps.to_string().as_bytes());
    mac.update(b"|");

    for step in path {
        mac.update(step.from_asset.as_bytes());
        mac.update(b",");
        mac.update(step.to_asset.as_bytes());
        mac.update(b",");
        mac.update(step.source.as_bytes());
        mac.update(b"|");
    }

    mac.update(expires_at.to_string().as_bytes());

    let result = mac.finalize();
    hex::encode(result.into_bytes())
}

/// Helper function to create the final `quote_id` combining expiry and signature
pub fn create_quote_id(
    secret: &[u8; 32],
    amount_in: &str,
    total: &str,
    slippage_bps: u32,
    path: &[HopFingerprint],
    expires_at: i64,
) -> String {
    let sig = generate_quote_signature(secret, amount_in, total, slippage_bps, path, expires_at);
    format!("{}:{}", expires_at, sig)
}

/// Validate a `quote_id` string
pub fn validate_quote_id(
    secret: &[u8; 32],
    quote_id: &str,
    amount_in: &str,
    total: &str,
    slippage_bps: u32,
    path: &[HopFingerprint],
) -> bool {
    let parts: Vec<&str> = quote_id.split(':').collect();
    if parts.len() != 2 {
        return false;
    }

    let expires_at_str = parts[0];
    let signature = parts[1];

    let expires_at = match expires_at_str.parse::<i64>() {
        Ok(val) => val,
        Err(_) => return false,
    };

    let now = chrono::Utc::now().timestamp_millis();
    if now > expires_at {
        return false; // Quote has expired
    }

    let expected_sig = generate_quote_signature(secret, amount_in, total, slippage_bps, path, expires_at);
    
    expected_sig == signature
}
