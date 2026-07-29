use base64::{engine::general_purpose, Engine as _};
use crate::routes::simulation_route::RouteDryRunPath;

/// Build a placeholder Soroban invoke XDR envelope for the given router and route.
///
/// NOTE: This produces a compact, base64-encoded placeholder that signals the
/// intended invoke target and route. It's intentionally lightweight so it can
/// be reviewed and replaced with a full XDR builder later. Frontends should
/// treat the string as an opaque base64 payload to sign.
pub fn build_soroban_invoke_xdr(
    router_contract_address: &str,
    route: &RouteDryRunPath,
    amount: &str,
    sender: &str,
    expires_at: i64,
) -> String {
    // Create a compact textual representation of the intended invoke payload.
    // This is NOT a real XDR envelope — it's a concise placeholder that will be
    // replaced by a proper XDR builder in a follow-up change. It uses base64 to
    // keep the SDK and clients happy that the field is present and opaque.
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("router={}", router_contract_address));
    parts.push(format!("sender={}", sender));
    parts.push(format!("amount={}", amount));
    parts.push(format!("expires_at={}", expires_at));

    // Represent the route hops as a compact path string
    let hops: Vec<String> = route
        .hops
        .iter()
        .map(|h| format!("{}->{}@{}", h.from_asset.to_canonical(), h.to_asset.to_canonical(), h.source))
        .collect();
    parts.push(format!("route={}", hops.join("|")));

    let payload = parts.join(";");

    // Base64-encode the textual payload so callers receive an opaque string.
    general_purpose::STANDARD.encode(payload.as_bytes())
}
