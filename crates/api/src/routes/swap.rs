//! Swap prepare/submit endpoints (issue #1051, #1046).
//!
//! These endpoints define the durable OpenAPI contract for the live swap
//! path: `prepare` builds an unsigned transaction envelope from a
//! pre-selected route, and `submit` accepts a signed envelope and submits it
//! on-chain. Neither transaction construction nor on-chain submission is
//! implemented yet (tracked under milestone M4 — Live swap path; see
//! `docs/readiness/live-swap-testnet-checklist.md`). Both handlers validate
//! their input using the same engine validation as `/api/v1/simulate/route`,
//! then return a documented `501 not_implemented` error so the SDK and
//! frontend can integrate against a stable, versioned contract today and
//! detect the moment real execution ships (see
//! `sdk-js/src/client.ts`'s `executeSwap`, which already expects this code).
//!
//! ## Execution Mode (issue #1046)
//!
//! Routes whose best venue includes an AMM hop require a Soroban router
//! contract invocation (not a classic `PathPaymentStrictSend`). The
//! `execution_mode` field in `SwapPrepareResponse` tells the frontend which
//! transaction type to build:
//! - `soroban_router` — Soroban invoke XDR targeting `ROUTER_CONTRACT_ADDRESS`
//! - `classic_path_payment` — classic Stellar `PathPaymentStrictSend` op

use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

use crate::{
    error::{ApiError, Result},
    models::ApiResponse,
    routes::simulation_route::{request_route_to_swap_path, RouteDryRunPath},
    state::AppState,
};

// ── Request / response types ─────────────────────────────────────────────────

/// Request body for `POST /api/v1/swap/prepare`.
#[derive(Debug, Deserialize, Clone, ToSchema)]
pub struct SwapPrepareRequest {
    /// Pre-selected route path (as produced by `/api/v1/routes`).
    pub route: RouteDryRunPath,
    /// Input amount.
    pub amount: String,
    /// Stellar account (G...) that will sign and submit the transaction.
    pub sender: String,
    /// Minimum acceptable output amount; the caller should abort signing if
    /// the prepared transaction quotes less than this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_output: Option<String>,
    /// Slippage tolerance in basis points (default: 50).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slippage_bps: Option<u32>,
    /// Cryptographic fingerprint binding the request parameters to a server-side quote.
    pub quote_id: String,
}

/// Execution mode for a prepared swap transaction.
///
/// Determines which on-chain transaction type the frontend must construct
/// from the prepared XDR envelope.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Route uses AMM pools — requires a Soroban invoke targeting the
    /// StellarRoute router contract.
    SorobanRouter,
    /// Route uses only SDEX orderbook — classic `PathPaymentStrictSend`.
    ClassicPathPayment,
}

/// Response body for `POST /api/v1/swap/prepare`.
///
/// Mirrors `ExecuteSwapResult` in `sdk-js/src/types.ts`.
#[derive(Debug, Serialize, Clone, ToSchema)]
pub struct SwapPrepareResponse {
    /// Base64-encoded unsigned transaction envelope (XDR) ready for signing.
    pub xdr_envelope: String,
    /// Expected output amount at the time of preparation.
    pub expected_output: String,
    /// Unix timestamp (ms) after which the prepared envelope should be
    /// considered stale and re-prepared.
    pub expires_at: i64,
    /// Which transaction type the frontend should build from the envelope.
    pub execution_mode: ExecutionMode,
    /// Soroban router contract address (present when `execution_mode` is
    /// `soroban_router`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_contract_address: Option<String>,
}

/// Request body for `POST /api/v1/swap/submit`.
#[derive(Debug, Deserialize, Clone, ToSchema)]
pub struct SwapSubmitRequest {
    /// Base64-encoded signed transaction envelope (XDR).
    pub xdr_envelope: String,
    /// Idempotency key correlating this submission with a prior `prepare`
    /// call; duplicate submissions for the same key should be rejected once
    /// submission is implemented.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote_id: Option<String>,
}

/// Response body for `POST /api/v1/swap/submit`.
#[derive(Debug, Serialize, Clone, ToSchema)]
pub struct SwapSubmitResponse {
    /// On-chain transaction hash.
    pub tx_hash: String,
    /// Submission status (e.g. `"pending"`, `"success"`, `"failed"`).
    pub status: String,
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// POST /api/v1/swap/prepare
///
/// Validates a pre-selected route and amount, then builds an unsigned
/// transaction envelope for the caller to sign. Transaction construction is
/// not implemented yet; a valid request currently returns `501
/// not_implemented` after passing validation.
#[utoipa::path(
    post,
    path = "/api/v1/swap/prepare",
    tag = "swap",
    request_body(
        content = SwapPrepareRequest,
        description = "Pre-selected route and amount to build an unsigned swap transaction for"
    ),
    responses(
        (status = 200, description = "Unsigned transaction envelope ready for signing", body = ApiResponse<SwapPrepareResponse>),
        (status = 400, description = "Invalid parameters", body = crate::models::ErrorResponse),
        (status = 501, description = "Swap transaction building is not yet available", body = crate::models::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::models::ErrorResponse),
    )
)]
pub async fn prepare_swap(
    State(state): State<Arc<AppState>>,
    _request_id: crate::middleware::RequestId,
    Json(body): Json<SwapPrepareRequest>,
) -> Result<Json<ApiResponse<SwapPrepareResponse>>> {
    // Validate incoming parameters and fingerprint
    validate_prepare_request(&body, &state.swap_hmac_secret)?;

    // Build the response or return appropriate validation/not-implemented errors
    match prepare_swap_logic(&body, &state.swap_hmac_secret, state.router_contract_address.as_deref()) {
        Ok(resp) => Ok(Json(ApiResponse::new(resp, ""))),
        Err(e) => Err(e),
    }
}

/// Core prepare_swap logic factored out for unit testing without needing a full AppState.
///
/// - `hmac_secret` is the server's 32-byte quote fingerprint secret.
/// - `router_contract_address` is an optional configured Soroban router contract ID.
pub fn prepare_swap_logic(
    body: &SwapPrepareRequest,
    hmac_secret: &[u8; 32],
    router_contract_address: Option<&str>,
) -> Result<SwapPrepareResponse> {
    // Execution mode resolution
    let execution_mode = determine_execution_mode(&body.route);

    // If Soroban router is required, the contract address must be configured.
    if execution_mode == ExecutionMode::SorobanRouter && router_contract_address.is_none() {
        return Err(ApiError::Validation(
            "route requires Soroban router but ROUTER_CONTRACT_ADDRESS is not configured".to_string(),
        ));
    }

    // For Soroban router mode, build an invoke envelope and return it.
    if execution_mode == ExecutionMode::SorobanRouter {
        let router_addr = router_contract_address.expect("checked above");
        // Use a placeholder sequence of 0 for unsigned envelope (frontend should sign/replace as needed).
        let xdr_envelope = crate::soroban_invoke::build_soroban_invoke_xdr(
            router_addr,
            &body.route,
            &body.amount,
            &body.sender,
            chrono::Utc::now().timestamp_millis(),
        );

        return Ok(SwapPrepareResponse {
            xdr_envelope,
            expected_output: "0".to_string(),
            expires_at: chrono::Utc::now().timestamp_millis(),
            execution_mode,
            router_contract_address: Some(router_addr.to_string()),
        });
    }

    // Classic path payment: not implemented yet — keep previous behavior.
    Err(ApiError::NotImplemented(
        "swap prepare (transaction building) for classic path payment is not yet available; see docs/readiness/live-swap-testnet-checklist.md".to_string(),
    ))
}


/// POST /api/v1/swap/submit
///
/// Accepts a signed transaction envelope and submits it on-chain.
/// Submission is not implemented yet; a valid request currently returns
/// `501 not_implemented` after passing validation.
#[utoipa::path(
    post,
    path = "/api/v1/swap/submit",
    tag = "swap",
    request_body(
        content = SwapSubmitRequest,
        description = "Signed transaction envelope to submit on-chain"
    ),
    responses(
        (status = 200, description = "Submission accepted", body = ApiResponse<SwapSubmitResponse>),
        (status = 400, description = "Invalid parameters", body = crate::models::ErrorResponse),
        (status = 501, description = "Swap submission is not yet available", body = crate::models::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::models::ErrorResponse),
    )
)]
pub async fn submit_swap(
    State(_state): State<Arc<AppState>>,
    _request_id: crate::middleware::RequestId,
    Json(body): Json<SwapSubmitRequest>,
) -> Result<Json<ApiResponse<SwapSubmitResponse>>> {
    if body.xdr_envelope.trim().is_empty() {
        return Err(ApiError::Validation(
            "xdr_envelope must not be empty".to_string(),
        ));
    }

    Err(ApiError::NotImplemented(
        "swap submit (on-chain submission) is not yet available; see \
         docs/readiness/live-swap-testnet-checklist.md"
            .to_string(),
    ))
}

// ── Validation ───────────────────────────────────────────────────────────────

fn validate_prepare_request(body: &SwapPrepareRequest, hmac_secret: &[u8; 32]) -> Result<()> {
    if body.amount.trim().is_empty() {
        return Err(ApiError::Validation("amount must be non-empty".to_string()));
    }

    let amount: f64 = body
        .amount
        .parse()
        .map_err(|_| ApiError::Validation("amount must be a valid number".to_string()))?;
    if !amount.is_finite() || amount <= 0.0 {
        return Err(ApiError::Validation(
            "amount must be greater than zero".to_string(),
        ));
    }

    if body.sender.trim().is_empty() {
        return Err(ApiError::Validation("sender must be non-empty".to_string()));
    }

    // Reuses the routing engine's own validation (contiguity, cycle
    // detection, non-empty hops) so `prepare` and `/api/v1/simulate/route`
    // never disagree about what counts as a valid route.
    request_route_to_swap_path(&body.route)?;

    // Validate quote_id
    let min_output = body.min_output.as_deref().unwrap_or("0");
    let slippage_bps = body.slippage_bps.unwrap_or(50);

    let mut canon_froms = Vec::with_capacity(body.route.hops.len());
    let mut canon_tos = Vec::with_capacity(body.route.hops.len());
    for step in &body.route.hops {
        canon_froms.push(step.from_asset.to_canonical());
        canon_tos.push(step.to_asset.to_canonical());
    }

    let fingerprint_hops: Vec<crate::fingerprint::HopFingerprint> = body
        .route
        .hops
        .iter()
        .enumerate()
        .map(|(i, step)| crate::fingerprint::HopFingerprint {
            from_asset: &canon_froms[i],
            to_asset: &canon_tos[i],
            source: &step.source,
        })
        .collect();

    if !crate::fingerprint::validate_quote_id(
        hmac_secret,
        &body.quote_id,
        &body.amount,
        min_output,
        slippage_bps,
        &fingerprint_hops,
    ) {
        return Err(ApiError::Validation(
            "quote fingerprint mismatch or expired: tampered route, amount, or expired quote"
                .to_string(),
        ));
    }

    Ok(())
}

// ── Execution mode resolution (issue #1046) ──────────────────────────────────

/// Inspect the route hops and decide whether the swap requires a Soroban
/// router invocation or can use a classic `PathPaymentStrictSend`.
///
/// Any hop whose `source` starts with `"amm:"` indicates an AMM pool,
/// which requires the Soroban router contract. Pure SDEX routes use
/// classic path payment.
pub fn determine_execution_mode(route: &RouteDryRunPath) -> ExecutionMode {
    let has_amm_hop = route.hops.iter().any(|hop| hop.source.starts_with("amm:"));
    if has_amm_hop {
        ExecutionMode::SorobanRouter
    } else {
        ExecutionMode::ClassicPathPayment
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::request::AssetPath;
    use crate::routes::simulation_route::RouteDryRunHop;

    fn mock_secret() -> [u8; 32] {
        [1u8; 32]
    }

    fn valid_request() -> SwapPrepareRequest {
        let route = RouteDryRunPath {
            hops: vec![RouteDryRunHop {
                from_asset: AssetPath::parse("native").unwrap(),
                to_asset: AssetPath::parse("USDC").unwrap(),
                source: "sdex".to_string(),
                fee_bps: Some(30),
                price: Some("0.12".to_string()),
                venue_ref: Some("sdex-venue".to_string()),
            }],
        };
        let amount = "100";
        let min_output = "0";
        let slippage = 50;
        let expires_at = chrono::Utc::now().timestamp_millis() + 10000;

        let fingerprint_hops: Vec<crate::fingerprint::HopFingerprint> = vec![
            crate::fingerprint::HopFingerprint {
                from_asset: "native",
                to_asset: "USDC",
                source: "sdex",
            }
        ];

        let quote_id = crate::fingerprint::create_quote_id(
            &mock_secret(),
            amount,
            min_output,
            slippage,
            &fingerprint_hops,
            expires_at
        );

        SwapPrepareRequest {
            route,
            amount: amount.to_string(),
            sender: "GABCDEF".to_string(),
            min_output: None,
            slippage_bps: None,
            quote_id,
        }
    }

    #[test]
    fn valid_request_passes_validation() {
        assert!(validate_prepare_request(&valid_request(), &mock_secret()).is_ok());
    }

    #[test]
    fn empty_amount_is_rejected() {
        let mut req = valid_request();
        req.amount = "".to_string();
        assert!(matches!(
            validate_prepare_request(&req, &mock_secret()),
            Err(ApiError::Validation(_))
        ));
    }

    #[test]
    fn zero_amount_is_rejected() {
        let mut req = valid_request();
        req.amount = "0".to_string();
        assert!(matches!(
            validate_prepare_request(&req, &mock_secret()),
            Err(ApiError::Validation(_))
        ));
    }

    #[test]
    fn empty_sender_is_rejected() {
        let mut req = valid_request();
        req.sender = "".to_string();
        assert!(matches!(
            validate_prepare_request(&req, &mock_secret()),
            Err(ApiError::Validation(_))
        ));
    }

    #[test]
    fn empty_route_is_rejected() {
        let mut req = valid_request();
        req.route = RouteDryRunPath { hops: vec![] };
        assert!(matches!(
            validate_prepare_request(&req, &mock_secret()),
            Err(ApiError::Validation(_))
        ));
    }

    // ── Execution mode tests (issue #1046) ────────────────────────────────

    #[test]
    fn sdex_only_route_selects_classic_path_payment() {
        let route = RouteDryRunPath {
            hops: vec![RouteDryRunHop {
                from_asset: AssetPath::parse("native").unwrap(),
                to_asset: AssetPath::parse("USDC").unwrap(),
                source: "sdex".to_string(),
                fee_bps: Some(20),
                price: None,
                venue_ref: None,
            }],
        };
        assert_eq!(determine_execution_mode(&route), ExecutionMode::ClassicPathPayment);
    }

    #[test]
    fn amm_route_selects_soroban_router() {
        let route = RouteDryRunPath {
            hops: vec![RouteDryRunHop {
                from_asset: AssetPath::parse("native").unwrap(),
                to_asset: AssetPath::parse("USDC").unwrap(),
                source: "amm:CABCDEF123456".to_string(),
                fee_bps: Some(30),
                price: None,
                venue_ref: Some("CABCDEF123456".to_string()),
            }],
        };
        assert_eq!(determine_execution_mode(&route), ExecutionMode::SorobanRouter);
    }

    #[test]
    fn mixed_sdex_and_amm_route_selects_soroban_router() {
        let route = RouteDryRunPath {
            hops: vec![
                RouteDryRunHop {
                    from_asset: AssetPath::parse("native").unwrap(),
                    to_asset: AssetPath::parse("USDC").unwrap(),
                    source: "sdex".to_string(),
                    fee_bps: Some(20),
                    price: None,
                    venue_ref: None,
                },
                RouteDryRunHop {
                    from_asset: AssetPath::parse("USDC").unwrap(),
                    to_asset: AssetPath::parse("EURC").unwrap(),
                    source: "amm:CPOOL123".to_string(),
                    fee_bps: Some(30),
                    price: None,
                    venue_ref: Some("CPOOL123".to_string()),
                },
            ],
        };
        assert_eq!(determine_execution_mode(&route), ExecutionMode::SorobanRouter);
    }

    #[test]
    fn execution_mode_serialises_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&ExecutionMode::SorobanRouter).unwrap(),
            "\"soroban_router\""
        );
        assert_eq!(
            serde_json::to_string(&ExecutionMode::ClassicPathPayment).unwrap(),
            "\"classic_path_payment\""
        );
    }

    // ── New tests for Soroban invoke building and router enforcement ─────

    #[test]
    fn soroban_route_builds_xdr_and_includes_router() {
        // Build an AMM route with a single amm hop
        let route = RouteDryRunPath {
            hops: vec![RouteDryRunHop {
                from_asset: AssetPath::parse("native").unwrap(),
                to_asset: AssetPath::parse("USDC").unwrap(),
                source: "amm:CPOOL123".to_string(),
                fee_bps: Some(30),
                price: None,
                venue_ref: Some("CPOOL123".to_string()),
            }],
        };

        let amount = "100";
        let min_output = "0";
        let slippage = 50;
        let expires_at = chrono::Utc::now().timestamp_millis() + 10000;

        let fingerprint_hops: Vec<crate::fingerprint::HopFingerprint> = vec![
            crate::fingerprint::HopFingerprint {
                from_asset: "native",
                to_asset: "USDC",
                source: "amm:CPOOL123",
            }
        ];

        let quote_id = crate::fingerprint::create_quote_id(
            &mock_secret(),
            amount,
            min_output,
            slippage,
            &fingerprint_hops,
            expires_at,
        );

        let req = SwapPrepareRequest {
            route: route.clone(),
            amount: amount.to_string(),
            sender: "GTEST".to_string(),
            min_output: None,
            slippage_bps: None,
            quote_id,
        };

        let res = prepare_swap_logic(&req, &mock_secret(), Some("CROUTER123"));
        assert!(res.is_ok());
        let resp = res.unwrap();
        assert_eq!(resp.execution_mode, ExecutionMode::SorobanRouter);
        assert!(resp.router_contract_address.is_some());
        assert!(!resp.xdr_envelope.is_empty());
    }

    #[test]
    fn soroban_route_is_rejected_when_router_unset() {
        let route = RouteDryRunPath {
            hops: vec![RouteDryRunHop {
                from_asset: AssetPath::parse("native").unwrap(),
                to_asset: AssetPath::parse("USDC").unwrap(),
                source: "amm:CPOOL123".to_string(),
                fee_bps: Some(30),
                price: None,
                venue_ref: Some("CPOOL123".to_string()),
            }],
        };

        let amount = "100";
        let min_output = "0";
        let slippage = 50;
        let expires_at = chrono::Utc::now().timestamp_millis() + 10000;

        let fingerprint_hops: Vec<crate::fingerprint::HopFingerprint> = vec![
            crate::fingerprint::HopFingerprint {
                from_asset: "native",
                to_asset: "USDC",
                source: "amm:CPOOL123",
            }
        ];

        let quote_id = crate::fingerprint::create_quote_id(
            &mock_secret(),
            amount,
            min_output,
            slippage,
            &fingerprint_hops,
            expires_at,
        );

        let req = SwapPrepareRequest {
            route: route.clone(),
            amount: amount.to_string(),
            sender: "GTEST".to_string(),
            min_output: None,
            slippage_bps: None,
            quote_id,
        };

        let res = prepare_swap_logic(&req, &mock_secret(), None);
        assert!(matches!(res, Err(ApiError::Validation(_))));
    }
}

