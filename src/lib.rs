use candid::{CandidType, Nat, Principal};
use ic_cdk::{query, update, api::msg_caller};
use sha2::{Sha256, Digest};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};

// ============================================================
// Types
// ============================================================

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct TokenInfo {
    pub symbol: String,
    pub ledger_id: Principal,
    pub decimals: u8,
    pub fee: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Merchant {
    pub principal: Principal,
    pub name: String,
    pub referrer: Option<Principal>,
    pub registered_at: u64,
    pub total_received: u64,
    pub payment_count: u64,
    pub features: Vec<String>,
    pub category: String,
    pub website: String,
    pub avatar: Option<Vec<u8>>,
    pub description: String,
    /// HTTPS webhook URL — called on payment confirmation (POST with JSON)
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Canister ID for inter-canister callback on payment
    #[serde(default)]
    pub webhook_canister: Option<Principal>,
    /// Method name for inter-canister callback
    #[serde(default)]
    pub webhook_method: Option<String>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct PaymentLink {
    pub id: String,
    pub merchant: Principal,
    pub amount_e8s: u64,
    pub description: String,
    /// Legacy single-token field (kept for backward compat with old state)
    #[serde(default)]
    pub token: String,
    /// Multi-token field (new)
    #[serde(default)]
    pub tokens: Vec<String>,
    pub created_at: u64,
    pub active: bool,
    pub allow_message: bool,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct Payment {
    pub id: String,
    pub link_id: String,
    pub payer: Principal,
    pub merchant: Principal,
    pub amount_e8s: u64,
    #[serde(default)]
    pub expected_amount_e8s: u64,
    pub merchant_amount_e8s: u64,
    pub fee_amount_e8s: u64,
    pub referrer_amount_e8s: u64,
    pub platform_amount_e8s: u64,
    pub token: String,
    pub status: PaymentStatus,
    pub created_at: u64,
    pub message: String,
    #[serde(default)]
    pub warning: Option<String>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum PaymentStatus {
    Pending,
    Completed,
    Failed,
    Withdrawal,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct MerchantStats {
    pub total_received_e8s: u64,
    pub payment_count: u64,
    pub payments: Vec<Payment>,
    pub links: Vec<PaymentLink>,
}

#[derive(CandidType, Deserialize)]
pub struct CreateLinkArgs {
    pub amount_e8s: u64,
    pub description: String,
    pub tokens: Vec<String>,
    pub allow_message: bool,
}

#[derive(CandidType, Deserialize)]
pub struct RegisterArgs {
    pub name: String,
    pub referral_code: Option<String>,
    pub features: Vec<String>,
    pub category: String,
    pub website: String,
}

#[derive(CandidType, Deserialize)]
pub struct UpdateMerchantArgs {
    pub name: String,
    pub description: String,
    pub category: String,
    pub website: String,
    pub features: Vec<String>,
    pub webhook_url: Option<String>,
    pub webhook_canister: Option<Principal>,
    pub webhook_method: Option<String>,
}

#[derive(CandidType, Deserialize)]
pub struct UpdateAvatarArgs {
    pub avatar: Vec<u8>,
}

#[derive(CandidType, Deserialize)]
pub struct PayArgs {
    pub link_id: String,
    pub token: String,
    pub message: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct PaymentSession {
    pub id: String,
    pub link_id: String,
    pub token: String,
    pub amount_e8s: u64,
    pub subaccount_hex: String,
    pub created_at: u64,
    pub confirmed: bool,
    pub message: String,
    #[serde(default)]
    pub payer: Option<Principal>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct StartPaymentResult {
    pub session: PaymentSession,
    pub address: PaymentAddress,
}

#[derive(CandidType, Deserialize)]
pub struct ConfirmPaymentArgs {
    pub session_id: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct PlatformStats {
    pub total_merchants: u64,
    pub total_payments: u64,
    pub total_volume_e8s: u64,
    pub total_fees_e8s: u64,
}

#[derive(CandidType, Deserialize)]
pub struct WithdrawArgs {
    pub token: String,
    pub amount: u64,
    pub to_principal: Principal,
    pub to_subaccount: Option<Vec<u8>>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct WithdrawResult {
    pub block_index: u64,
    pub token: String,
    pub amount: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct PaymentAddress {
    pub owner: Principal,
    pub subaccount_hex: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct DonationLink {
    pub id: String,
    pub merchant: Principal,
    pub tokens: Vec<String>,
    pub description: String,
    pub min_amount_e8s: u64,
    pub created_at: u64,
    pub active: bool,
    pub allow_message: bool,
}

#[derive(CandidType, Deserialize)]
pub struct CreateDonationLinkArgs {
    pub tokens: Vec<String>,
    pub description: String,
    pub min_amount_e8s: u64,
    pub allow_message: bool,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct DonationSession {
    pub id: String,
    pub link_id: String,
    pub token: String,
    pub amount_e8s: u64,
    pub subaccount_hex: String,
    pub created_at: u64,
    pub confirmed: bool,
    pub message: String,
    #[serde(default)]
    pub payer: Option<Principal>,
}

#[derive(CandidType, Deserialize)]
pub struct StartDonationArgs {
    pub link_id: String,
    pub amount_e8s: u64,
    pub token: String,
    pub message: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct StartDonationResult {
    pub session: DonationSession,
    pub address: PaymentAddress,
}

#[derive(CandidType, Deserialize)]
pub struct ConfirmDonationArgs {
    pub donation_id: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct AdminMerchantDetail {
    pub merchant: Merchant,
    pub links: Vec<PaymentLink>,
    pub donation_links: Vec<DonationLink>,
    pub payments: Vec<Payment>,
    pub balances: Vec<(String, u64)>,
}

// ============================================================
// Escrow types
// ============================================================

#[derive(CandidType, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum EscrowStatus {
    Frozen,
    Unlocked,
    Expired,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReferrerEscrow {
    pub status: EscrowStatus,
    pub frozen_balances: HashMap<String, u64>,
    pub first_referral_at: u64,
    pub qualifying_txns: HashMap<Principal, u64>,
    pub qualified_merchants: Vec<Principal>,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct BalanceInfo {
    pub token: String,
    pub available: u64,
    pub frozen: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PendingWithdrawal {
    pub caller: Principal,
    pub token: String,
    pub amount: u64,
    pub created_at: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct FailedSweep {
    pub payment_id: String,
    pub subaccount: Vec<u8>,
    pub token: String,
    pub amount: u64,
    pub error: String,
    pub created_at: u64,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct LogEntry {
    pub timestamp: u64,
    pub level: String,
    pub category: String,
    pub message: String,
    pub details: String,
}

// ============================================================
// ICRC types for inter-canister calls
// ============================================================

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct IcrcAccount {
    pub owner: Principal,
    pub subaccount: Option<Vec<u8>>,
}

#[derive(CandidType, Serialize)]
struct Icrc1TransferArgs {
    pub from_subaccount: Option<Vec<u8>>,
    pub to: IcrcAccount,
    pub amount: Nat,
    pub fee: Option<Nat>,
    pub memo: Option<Vec<u8>>,
    pub created_at_time: Option<u64>,
}

#[derive(CandidType, Deserialize, Debug)]
enum Icrc1TransferResult {
    Ok(Nat),
    Err(Icrc1TransferError),
}

#[derive(CandidType, Deserialize, Debug)]
enum Icrc1TransferError {
    BadFee { expected_fee: Nat },
    BadBurn { min_burn_amount: Nat },
    InsufficientFunds { balance: Nat },
    TooOld,
    CreatedInFuture { ledger_time: u64 },
    Duplicate { duplicate_of: Nat },
    TemporarilyUnavailable,
    GenericError { error_code: Nat, message: String },
}

// ============================================================
// Helpers
// ============================================================

fn link_id_to_subaccount(link_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(link_id.as_bytes());
    let result = hasher.finalize();
    let mut sub = [0u8; 32];
    sub.copy_from_slice(&result);
    sub
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn validate_len(field: &str, val: &str, max: usize) {
    if val.len() > max {
        ic_cdk::trap(&format!("{} too long (max {} bytes)", field, max));
    }
}

/// Generate a non-sequential session ID using SHA256 hash of counter + canister_id + timestamp.
fn generate_session_id(prefix: &str, counter: u64) -> String {
    let canister_id = ic_cdk::api::canister_self();
    let now = ic_cdk::api::time();
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(counter.to_be_bytes());
    hasher.update(canister_id.as_slice());
    hasher.update(now.to_be_bytes());
    let hash = hasher.finalize();
    format!("{}_{}", prefix, bytes_to_hex(&hash[..16]))
}

const MAX_LOG_ENTRIES: usize = 10_000;

fn emit_log(level: &str, category: &str, message: &str, details: &str) {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if state.logs.len() >= MAX_LOG_ENTRIES {
            state.logs.pop_front();
        }
        state.logs.push_back(LogEntry {
            timestamp: ic_cdk::api::time(),
            level: level.to_string(),
            category: category.to_string(),
            message: message.to_string(),
            details: details.to_string(),
        });
        state.total_log_count += 1;
    });
}

// ============================================================
// State
// ============================================================

#[derive(Serialize, Deserialize)]
struct State {
    merchants: HashMap<Principal, Merchant>,
    payment_links: HashMap<String, PaymentLink>,
    payments: HashMap<String, Payment>,  // keyed by payment id
    next_link_id: u64,
    next_payment_id: u64,
    platform_wallet: Option<Principal>,
    admins: Vec<Principal>,
    total_fees_e8s: u64,
    token_registry: Vec<TokenInfo>,
    merchant_balances: HashMap<Principal, HashMap<String, u64>>,
    platform_balances: HashMap<String, u64>,
    payment_sessions: HashMap<String, PaymentSession>,
    next_payment_session_id: u64,
    donation_links: HashMap<String, DonationLink>,
    donation_sessions: HashMap<String, DonationSession>,
    next_donation_link_id: u64,
    next_donation_id: u64,
    #[serde(default)]
    referrer_escrows: HashMap<Principal, ReferrerEscrow>,
    #[serde(default)]
    logs: VecDeque<LogEntry>,
    #[serde(default)]
    pending_withdrawals: HashMap<String, PendingWithdrawal>,
    #[serde(default)]
    next_withdrawal_id: u64,
    #[serde(default)]
    failed_sweeps: Vec<FailedSweep>,
    #[serde(default)]
    state_version: u64,
    #[serde(default)]
    total_log_count: u64,
    /// Cached token prices in USD cents (e.g. ICP => 2000 means $20.00)
    #[serde(default)]
    token_prices_usd_cents: HashMap<String, u64>,
    #[serde(default)]
    prices_updated_at: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            merchants: HashMap::new(),
            payment_links: HashMap::new(),
            payments: HashMap::new(),
            next_link_id: 0,
            next_payment_id: 0,
            platform_wallet: None,
            admins: Vec::new(),
            total_fees_e8s: 0,
            token_registry: Vec::new(),
            merchant_balances: HashMap::new(),
            platform_balances: HashMap::new(),
            payment_sessions: HashMap::new(),
            next_payment_session_id: 0,
            donation_links: HashMap::new(),
            donation_sessions: HashMap::new(),
            next_donation_link_id: 0,
            next_donation_id: 0,
            referrer_escrows: HashMap::new(),
            logs: VecDeque::new(),
            pending_withdrawals: HashMap::new(),
            next_withdrawal_id: 0,
            failed_sweeps: Vec::new(),
            state_version: 1,
            total_log_count: 0,
            token_prices_usd_cents: HashMap::new(),
            prices_updated_at: 0,
        }
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

// ============================================================
// Constants
// ============================================================

const FEE_BPS: u64 = 50;
const REFERRER_SHARE_HIGH_BPS: u64 = 9000;
const REFERRER_SHARE_LOW_BPS: u64 = 1000;
const REFERRAL_HIGH_PERIOD_NS: u64 = 100 * 24 * 60 * 60 * 1_000_000_000;
const REFERRAL_TOTAL_PERIOD_NS: u64 = 200 * 24 * 60 * 60 * 1_000_000_000;

/// Sessions older than 1 hour are expired
const SESSION_EXPIRY_NS: u64 = 60 * 60 * 1_000_000_000;

/// Escrow period: 90 days to unlock referral earnings
const ESCROW_PERIOD_NS: u64 = 90 * 24 * 60 * 60 * 1_000_000_000;

/// Minimum qualifying transactions per merchant for escrow unlock
const ESCROW_MIN_TXNS: u64 = 5;

/// Minimum number of qualified merchants to unlock escrow
const ESCROW_MIN_MERCHANTS: usize = 2;

/// Max active sessions globally (rate limit)
const MAX_ACTIVE_SESSIONS: usize = 1000;

/// Minimum payment amount (in token's native units) that counts as a qualifying transaction (~$1).
fn min_qualifying_amount(token: &str) -> u64 {
    match token {
        "ckUSDC" => 1_000_000,            // 1 USDC (6 decimals)
        "ICP"    => 5_000_000,             // 0.05 ICP (~$1 at $20/ICP)
        "ckBTC"  => 1_500,                 // 0.000015 BTC (~$1 at $67k)
        "ckETH"  => 300_000_000_000_000,   // 0.0003 ETH (~$1 at $3.3k)
        _        => u64::MAX,
    }
}

fn default_token_registry() -> Vec<TokenInfo> {
    vec![
        TokenInfo {
            symbol: "ICP".into(),
            ledger_id: Principal::from_text("ryjl3-tyaaa-aaaaa-aaaba-cai").unwrap(),
            decimals: 8,
            fee: 10_000,
        },
        TokenInfo {
            symbol: "ckBTC".into(),
            ledger_id: Principal::from_text("mxzaz-hqaaa-aaaar-qaada-cai").unwrap(),
            decimals: 8,
            fee: 10,
        },
        TokenInfo {
            symbol: "ckETH".into(),
            ledger_id: Principal::from_text("ss2fx-dyaaa-aaaar-qacoq-cai").unwrap(),
            decimals: 18,
            fee: 2_000_000_000_000,
        },
        TokenInfo {
            symbol: "ckUSDC".into(),
            ledger_id: Principal::from_text("xevnm-gaaaa-aaaar-qafnq-cai").unwrap(),
            decimals: 6,
            fee: 10_000,
        },
    ]
}

// ============================================================
// Stable storage: pre_upgrade / post_upgrade
// ============================================================

#[ic_cdk::pre_upgrade]
fn pre_upgrade() {
    STATE.with(|s| {
        let state = s.borrow();
        let mut buf = Vec::new();
        ciborium::into_writer(&*state, &mut buf)
            .expect("Failed to serialize state");
        ic_cdk::storage::stable_save((buf,))
            .expect("Failed to save state to stable memory");
    });
}

#[ic_cdk::post_upgrade]
fn post_upgrade() {
    let (buf,): (Vec<u8>,) = ic_cdk::storage::stable_restore()
        .unwrap_or_else(|_| (Vec::new(),));

    if !buf.is_empty() {
        let restored: State = ciborium::from_reader(&buf[..])
            .expect("Failed to deserialize state from stable memory");
        STATE.with(|s| {
            *s.borrow_mut() = restored;
        });
    }

    // Ensure token registry is populated
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if state.token_registry.is_empty() {
            state.token_registry = default_token_registry();
        }
        if state.platform_wallet.is_none() {
            state.platform_wallet = Some(msg_caller());
        }

        // TODO: Replace with your mainnet principal before deploy
        // if let Ok(p) = Principal::from_text("YOUR-PRINCIPAL-HERE") {
        //     if !state.admins.contains(&p) { state.admins.push(p); }
        // }

        // Migrate PaymentLinks: old `token` field → new `tokens` vec
        for link in state.payment_links.values_mut() {
            if link.tokens.is_empty() && !link.token.is_empty() {
                link.tokens = vec![link.token.clone()];
            }
        }

        // Migrate Payments: set expected_amount_e8s for old records
        for payment in state.payments.values_mut() {
            if payment.expected_amount_e8s == 0 && payment.amount_e8s > 0 {
                payment.expected_amount_e8s = payment.amount_e8s;
            }
        }

        // Grandfather existing referrers: if they have referrals with completed payments
        // but no escrow entry, mark them as Unlocked
        let existing_referrers: HashSet<Principal> = state.merchants.values()
            .filter_map(|m| m.referrer)
            .collect();
        for referrer in &existing_referrers {
            if !state.referrer_escrows.contains_key(referrer) {
                let has_earnings = state.payments.values().any(|p| {
                    p.referrer_amount_e8s > 0
                        && p.status == PaymentStatus::Completed
                        && state.merchants.get(&p.merchant)
                            .and_then(|m| m.referrer)
                            .map_or(false, |r| r == *referrer)
                });
                if has_earnings {
                    state.referrer_escrows.insert(*referrer, ReferrerEscrow {
                        status: EscrowStatus::Unlocked,
                        frozen_balances: HashMap::new(),
                        first_referral_at: 0,
                        qualifying_txns: HashMap::new(),
                        qualified_merchants: Vec::new(),
                    });
                }
            }
        }
    });

    // Refund any pending withdrawals (canister crashed mid-transfer)
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let pending: Vec<PendingWithdrawal> = state.pending_withdrawals.drain().map(|(_, v)| v).collect();
        let now = ic_cdk::api::time();
        for pw in pending {
            if state.logs.len() >= MAX_LOG_ENTRIES {
                state.logs.pop_front();
            }
            state.logs.push_back(LogEntry {
                timestamp: now,
                level: "warn".to_string(),
                category: "withdrawal".to_string(),
                message: "Refunding pending withdrawal after upgrade".to_string(),
                details: format!("caller: {}, token: {}, amount: {}", pw.caller, pw.token, pw.amount),
            });
            *state.merchant_balances
                .entry(pw.caller)
                .or_default()
                .entry(pw.token)
                .or_insert(0) += pw.amount;
        }
    });

    // Reconstruct timers for frozen escrows
    let frozen_escrows: Vec<(Principal, u64)> = STATE.with(|s| {
        let state = s.borrow();
        state.referrer_escrows.iter()
            .filter(|(_, e)| e.status == EscrowStatus::Frozen)
            .map(|(p, e)| (*p, e.first_referral_at))
            .collect()
    });

    let now = ic_cdk::api::time();
    for (referrer, first_referral_at) in frozen_escrows {
        let elapsed = now.saturating_sub(first_referral_at);
        if elapsed >= ESCROW_PERIOD_NS {
            expire_escrow(referrer);
        } else {
            schedule_escrow_timer(referrer, ESCROW_PERIOD_NS - elapsed);
        }
    }

    // Start automatic price refresh
    schedule_price_refresh();
}

/// Auto-refresh token prices every 10 minutes via CoinGecko HTTPS outcall.
const PRICE_REFRESH_INTERVAL_NS: u64 = 10 * 60 * 1_000_000_000; // 10 min

fn schedule_price_refresh() {
    // Fetch immediately (after 2 sec delay to let canister settle)
    ic_cdk_timers::set_timer(std::time::Duration::from_secs(2), async {
        do_price_refresh().await;
    });
    // Then repeat every 10 minutes
    ic_cdk_timers::set_timer_interval(
        std::time::Duration::from_nanos(PRICE_REFRESH_INTERVAL_NS),
        || async { do_price_refresh().await },
    );
}

async fn do_price_refresh() {
    let url = "https://api.coingecko.com/api/v3/simple/price?ids=internet-computer,bitcoin,ethereum,usd-coin&vs_currencies=usd";

    let request = CanisterHttpRequestArgs {
        url: url.to_string(),
        max_response_bytes: Some(2048),
        method: HttpMethod::get,
        headers: vec![HttpHeader {
            name: "User-Agent".to_string(),
            value: "FusionPay-Canister".to_string(),
        }],
        body: None,
        transform: None,
    };

    let management_canister = Principal::management_canister();
    let call_result = ic_cdk::call::Call::unbounded_wait(management_canister, "http_request")
        .with_arg(&request)
        .await;

    match call_result {
        Ok(resp) => {
            if let Ok((http_resp,)) = resp.candid::<(HttpResponse,)>() {
                if let Ok(body_str) = String::from_utf8(http_resp.body) {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body_str) {
                        let mappings = [
                            ("internet-computer", "ICP"),
                            ("bitcoin", "ckBTC"),
                            ("ethereum", "ckETH"),
                            ("usd-coin", "ckUSDC"),
                        ];
                        let now = ic_cdk::api::time();
                        STATE.with(|s| {
                            let mut state = s.borrow_mut();
                            for (cg_id, symbol) in &mappings {
                                if let Some(price) = json.get(cg_id)
                                    .and_then(|v| v.get("usd"))
                                    .and_then(|v| v.as_f64())
                                {
                                    let cents = (price * 100.0) as u64;
                                    state.token_prices_usd_cents.insert(symbol.to_string(), cents);
                                }
                            }
                            state.prices_updated_at = now;
                        });
                    }
                }
            }
        }
        Err(_) => {
            // Silently fail — prices stay at previous values
        }
    }
}

#[ic_cdk::init]
fn init() {
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        state.platform_wallet = Some(msg_caller());
        state.token_registry = default_token_registry();
        // TODO: Replace with your mainnet principal before deploy
        // if let Ok(p) = Principal::from_text("YOUR-PRINCIPAL-HERE") {
        //     if !state.admins.contains(&p) { state.admins.push(p); }
        // }
    });

    // Start automatic price refresh
    schedule_price_refresh();
}

// ============================================================
// Session cleanup helper
// ============================================================

/// Expire a frozen escrow: move frozen funds to platform.
fn expire_escrow(referrer: Principal) {
    let forfeited: u64 = STATE.with(|s| {
        let mut state = s.borrow_mut();
        let frozen: Vec<(String, u64)> = state.referrer_escrows.get(&referrer)
            .filter(|e| e.status == EscrowStatus::Frozen)
            .map(|e| e.frozen_balances.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default();

        let total: u64 = frozen.iter().map(|(_, a)| a).sum();
        if !frozen.is_empty() {
            for (tok, amt) in &frozen {
                *state.platform_balances.entry(tok.clone()).or_insert(0) += amt;
            }
            if let Some(escrow) = state.referrer_escrows.get_mut(&referrer) {
                escrow.frozen_balances.clear();
                escrow.status = EscrowStatus::Expired;
            }
        }
        total
    });

    if forfeited > 0 {
        emit_log("warn", "escrow", "Escrow expired, funds forfeited",
            &format!("referrer: {}, forfeited: {}", referrer, forfeited));
    }
}

/// Schedule an escrow expiry timer for the given referrer.
fn schedule_escrow_timer(referrer: Principal, remaining_ns: u64) {
    let duration = std::time::Duration::from_nanos(remaining_ns);
    ic_cdk_timers::set_timer(duration, async move {
        expire_escrow(referrer);
    });
}

fn cleanup_expired_sessions(state: &mut State) {
    let now = ic_cdk::api::time();
    let cutoff = now.saturating_sub(SESSION_EXPIRY_NS);

    state.payment_sessions.retain(|_, s| {
        s.confirmed || s.created_at > cutoff
    });
    state.donation_sessions.retain(|_, s| {
        s.confirmed || s.created_at > cutoff
    });
}


// ============================================================
// Token registry
// ============================================================

#[query]
fn get_supported_tokens() -> Vec<TokenInfo> {
    STATE.with(|s| s.borrow().token_registry.clone())
}

// ============================================================
// Payment sessions
// ============================================================

#[update]
fn start_payment(args: PayArgs) -> StartPaymentResult {
    validate_len("message", &args.message, 500);
    validate_len("token", &args.token, 20);
    let caller = msg_caller();
    let now = ic_cdk::api::time();

    STATE.with(|s| {
        let mut state = s.borrow_mut();

        // Cleanup expired sessions first
        cleanup_expired_sessions(&mut state);

        // Rate limit: cap total active sessions
        let active = state.payment_sessions.values()
            .filter(|s| !s.confirmed)
            .count()
            + state.donation_sessions.values()
                .filter(|s| !s.confirmed)
                .count();
        if active > MAX_ACTIVE_SESSIONS {
            ic_cdk::trap("Too many pending sessions, please try again later");
        }

        let link = state.payment_links.get(&args.link_id)
            .unwrap_or_else(|| ic_cdk::trap("Payment link not found"))
            .clone();

        if !link.active {
            ic_cdk::trap("Payment link is no longer active");
        }

        if !link.tokens.contains(&args.token) {
            ic_cdk::trap("Token not accepted by this payment link");
        }

        // Convert amount from link's base token to the selected payment token via USD prices
        let first_tok = link.tokens.first().map(|s| s.as_str()).unwrap_or("ICP");
        let adjusted_amount = if first_tok == args.token {
            // Same token, no conversion needed
            link.amount_e8s
        } else {
            // Cross-token: convert via USD prices
            let first_price = state.token_prices_usd_cents.get(first_tok).copied().unwrap_or(0);
            let pay_price = state.token_prices_usd_cents.get(args.token.as_str()).copied().unwrap_or(0);
            if first_price == 0 || pay_price == 0 {
                ic_cdk::trap("Token prices not available for conversion. Please try again later.");
            }
            let first_dec = state.token_registry.iter()
                .find(|t| t.symbol == first_tok).map(|t| t.decimals).unwrap_or(8);
            let pay_dec = state.token_registry.iter()
                .find(|t| t.symbol == args.token).map(|t| t.decimals).unwrap_or(8);
            // USD value = amount_e8s * first_price / 10^first_dec / 100
            // target_amount = usd_value * 100 * 10^pay_dec / pay_price
            // Combined: amount_e8s * first_price * 10^pay_dec / (pay_price * 10^first_dec)
            let numerator = link.amount_e8s as u128 * first_price as u128
                * 10u128.pow(pay_dec as u32);
            let denominator = pay_price as u128 * 10u128.pow(first_dec as u32);
            if denominator == 0 { ic_cdk::trap("Division by zero in price conversion"); }
            let result = numerator / denominator;
            if result > u64::MAX as u128 { ic_cdk::trap("Amount overflow in price conversion"); }
            result as u64
        };

        let sess_id = generate_session_id("psess", state.next_payment_session_id);
        state.next_payment_session_id += 1;

        let subaccount = link_id_to_subaccount(&sess_id);
        let subaccount_hex = bytes_to_hex(&subaccount);

        let session = PaymentSession {
            id: sess_id.clone(),
            link_id: args.link_id,
            token: args.token,
            amount_e8s: adjusted_amount,
            subaccount_hex: subaccount_hex.clone(),
            created_at: now,
            confirmed: false,
            message: if link.allow_message { args.message } else { String::new() },
            payer: Some(caller),
        };

        state.payment_sessions.insert(sess_id, session.clone());

        let address = PaymentAddress {
            owner: ic_cdk::api::canister_self(),
            subaccount_hex,
        };

        StartPaymentResult { session, address }
    })
}

// ============================================================
// Merchant registration
// ============================================================

#[update]
fn register_merchant(args: RegisterArgs) -> Merchant {
    validate_len("name", &args.name, 100);
    validate_len("category", &args.category, 50);
    validate_len("website", &args.website, 200);
    if args.features.len() > 10 { ic_cdk::trap("Too many features (max 10)"); }
    for f in &args.features { validate_len("feature", f, 50); }

    let principal = msg_caller();
    let now = ic_cdk::api::time();

    let merchant = STATE.with(|s| {
        let mut state = s.borrow_mut();

        if state.merchants.contains_key(&principal) {
            ic_cdk::trap("Merchant already registered");
        }

        let referrer = args.referral_code.and_then(|code| {
            let p = Principal::from_text(&code).ok()?;
            if state.merchants.contains_key(&p) {
                Some(p)
            } else {
                None
            }
        });

        let merchant = Merchant {
            principal,
            name: args.name,
            referrer,
            registered_at: now,
            total_received: 0,
            payment_count: 0,
            features: args.features,
            category: args.category,
            website: args.website,
            avatar: None,
            description: String::new(),
            webhook_url: None,
            webhook_canister: None,
            webhook_method: None,
        };

        state.merchants.insert(principal, merchant.clone());
        merchant
    });

    let ref_str = match &merchant.referrer {
        Some(r) => format!(", referrer: {}", r),
        None => String::new(),
    };
    emit_log("info", "merchant", "Merchant registered",
        &format!("principal: {}, name: {}{}", principal, merchant.name, ref_str));

    merchant
}

#[update]
fn update_avatar(args: UpdateAvatarArgs) -> bool {
    let principal = msg_caller();
    if args.avatar.len() > 150_000 {
        ic_cdk::trap("Avatar too large (max 150KB)");
    }
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let merchant = state.merchants.get_mut(&principal)
            .unwrap_or_else(|| ic_cdk::trap("Not registered"));
        merchant.avatar = Some(args.avatar);
        true
    })
}

#[query]
fn get_merchant_public(merchant_principal: Principal) -> Option<Merchant> {
    STATE.with(|s| {
        let state = s.borrow();
        state.merchants.get(&merchant_principal).cloned()
    })
}

#[query]
fn get_merchant() -> Option<Merchant> {
    let principal = msg_caller();
    STATE.with(|s| s.borrow().merchants.get(&principal).cloned())
}

#[query]
fn is_registered() -> bool {
    let principal = msg_caller();
    STATE.with(|s| s.borrow().merchants.contains_key(&principal))
}

// ============================================================
// Payment links
// ============================================================

#[update]
fn create_payment_link(args: CreateLinkArgs) -> PaymentLink {
    validate_len("description", &args.description, 500);
    if args.tokens.is_empty() {
        ic_cdk::trap("At least one token must be selected");
    }
    if args.tokens.len() > 10 { ic_cdk::trap("Too many tokens (max 10)"); }
    for tok in &args.tokens { validate_len("token", tok, 20); }

    let principal = msg_caller();
    let now = ic_cdk::api::time();

    STATE.with(|s| {
        let mut state = s.borrow_mut();

        if !state.merchants.contains_key(&principal) {
            ic_cdk::trap("Not registered as merchant");
        }

        if args.amount_e8s == 0 {
            ic_cdk::trap("Amount must be greater than 0");
        }

        for tok in &args.tokens {
            if !state.token_registry.iter().any(|t| &t.symbol == tok) {
                ic_cdk::trap(&format!("Unsupported token: {}", tok));
            }
        }

        let id = format!("link_{}", state.next_link_id);
        state.next_link_id += 1;

        let link = PaymentLink {
            id: id.clone(),
            merchant: principal,
            amount_e8s: args.amount_e8s,
            description: args.description,
            token: args.tokens.first().cloned().unwrap_or_default(),
            tokens: args.tokens,
            created_at: now,
            active: true,
            allow_message: args.allow_message,
        };

        state.payment_links.insert(id, link.clone());
        link
    })
}

#[query]
fn get_payment_link(link_id: String) -> Option<PaymentLink> {
    STATE.with(|s| s.borrow().payment_links.get(&link_id).cloned())
}

#[update]
fn deactivate_payment_link(link_id: String) {
    let principal = msg_caller();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let link = state.payment_links.get_mut(&link_id)
            .unwrap_or_else(|| ic_cdk::trap("Link not found"));
        if link.merchant != principal {
            ic_cdk::trap("Not your link");
        }
        link.active = false;
    });
}

#[query]
fn get_merchant_links() -> Vec<PaymentLink> {
    let principal = msg_caller();
    STATE.with(|s| {
        s.borrow()
            .payment_links
            .values()
            .filter(|l| l.merchant == principal)
            .cloned()
            .collect()
    })
}

// ============================================================
// Payment processing (ICRC-2)
// ============================================================

/// Calculate fee split considering referral
fn calculate_split(amount_e8s: u64, merchant_principal: Principal, state: &State) -> (u64, u64, u64, u64) {
    let fee_e8s = amount_e8s * FEE_BPS / 10_000;
    let merchant_e8s = amount_e8s - fee_e8s;
    let now = ic_cdk::api::time();

    let (referrer_e8s, platform_e8s) = if let Some(merchant) = state.merchants.get(&merchant_principal) {
        if let Some(_referrer) = &merchant.referrer {
            let age_ns = now.saturating_sub(merchant.registered_at);
            if age_ns < REFERRAL_HIGH_PERIOD_NS {
                let r = fee_e8s * REFERRER_SHARE_HIGH_BPS / 10_000;
                (r, fee_e8s - r)
            } else if age_ns < REFERRAL_TOTAL_PERIOD_NS {
                let r = fee_e8s * REFERRER_SHARE_LOW_BPS / 10_000;
                (r, fee_e8s - r)
            } else {
                (0u64, fee_e8s)
            }
        } else {
            (0u64, fee_e8s)
        }
    } else {
        (0u64, fee_e8s)
    };

    (merchant_e8s, fee_e8s, referrer_e8s, platform_e8s)
}

/// Only the payer who created the session can confirm it.
#[update]
async fn confirm_payment(args: ConfirmPaymentArgs) -> Payment {
    let caller = msg_caller();
    let now = ic_cdk::api::time();

    let (session, link, merchant_data, token_info, payment_id) = STATE.with(|s| {
        let mut state = s.borrow_mut();

        let session = state.payment_sessions.get(&args.session_id)
            .unwrap_or_else(|| ic_cdk::trap("Payment session not found"))
            .clone();

        if session.confirmed {
            ic_cdk::trap("Payment already confirmed");
        }

        // Validate that the caller is the original payer
        if let Some(payer) = session.payer {
            if payer != caller {
                ic_cdk::trap("Access denied: only the session creator can confirm payment");
            }
        }

        let link = state.payment_links.get(&session.link_id)
            .unwrap_or_else(|| ic_cdk::trap("Payment link not found"))
            .clone();

        let merchant_data = state.merchants.get(&link.merchant)
            .unwrap_or_else(|| ic_cdk::trap("Merchant not found"))
            .clone();

        let token_info = state.token_registry.iter()
            .find(|t| t.symbol == session.token)
            .unwrap_or_else(|| ic_cdk::trap("Unsupported token"))
            .clone();

        let payment_id = format!("pay_{}", state.next_payment_id);
        state.next_payment_id += 1;

        (session, link, merchant_data, token_info, payment_id)
    });

    let subaccount = link_id_to_subaccount(&session.id);
    let message = session.message.clone();
    let payment = credit_and_sweep(
        subaccount, session.amount_e8s, &link.merchant, &merchant_data,
        &token_info, &session.token, payment_id, &session.link_id,
        caller, now, false, message,
    ).await;

    // Mark session as confirmed
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if let Some(sess) = state.payment_sessions.get_mut(&args.session_id) {
            sess.confirmed = true;
        }
    });

    emit_log("info", "payment", "Payment confirmed",
        &format!("id: {}, merchant: {}, payer: {}, amount: {} {}, fee: {}, referrer_fee: {}, platform_fee: {}",
            payment.id, payment.merchant, payment.payer,
            payment.amount_e8s, payment.token,
            payment.fee_amount_e8s, payment.referrer_amount_e8s, payment.platform_amount_e8s));

    payment
}

// ============================================================
// Donation links
// ============================================================

#[update]
fn create_donation_link(args: CreateDonationLinkArgs) -> DonationLink {
    validate_len("description", &args.description, 500);
    if args.tokens.len() > 10 { ic_cdk::trap("Too many tokens (max 10)"); }
    for tok in &args.tokens { validate_len("token", tok, 20); }

    let principal = msg_caller();
    let now = ic_cdk::api::time();

    STATE.with(|s| {
        let mut state = s.borrow_mut();

        if !state.merchants.contains_key(&principal) {
            ic_cdk::trap("Not registered as merchant");
        }

        if args.tokens.is_empty() {
            ic_cdk::trap("At least one token must be selected");
        }
        for tok in &args.tokens {
            if !state.token_registry.iter().any(|t| &t.symbol == tok) {
                ic_cdk::trap(&format!("Unsupported token: {}", tok));
            }
        }

        let id = format!("dlink_{}", state.next_donation_link_id);
        state.next_donation_link_id += 1;

        let link = DonationLink {
            id: id.clone(),
            merchant: principal,
            tokens: args.tokens,
            description: args.description,
            min_amount_e8s: args.min_amount_e8s,
            created_at: now,
            active: true,
            allow_message: args.allow_message,
        };

        state.donation_links.insert(id, link.clone());
        link
    })
}

#[query]
fn get_donation_link(link_id: String) -> Option<DonationLink> {
    STATE.with(|s| s.borrow().donation_links.get(&link_id).cloned())
}

#[query]
fn get_merchant_donation_links() -> Vec<DonationLink> {
    let principal = msg_caller();
    STATE.with(|s| {
        s.borrow()
            .donation_links
            .values()
            .filter(|l| l.merchant == principal)
            .cloned()
            .collect()
    })
}

#[update]
fn deactivate_donation_link(link_id: String) {
    let principal = msg_caller();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let link = state.donation_links.get_mut(&link_id)
            .unwrap_or_else(|| ic_cdk::trap("Donation link not found"));
        if link.merchant != principal {
            ic_cdk::trap("Not your link");
        }
        link.active = false;
    });
}

#[update]
fn start_donation(args: StartDonationArgs) -> StartDonationResult {
    validate_len("message", &args.message, 500);
    validate_len("token", &args.token, 20);
    let now = ic_cdk::api::time();

    STATE.with(|s| {
        let mut state = s.borrow_mut();

        // Cleanup expired sessions
        cleanup_expired_sessions(&mut state);

        // Rate limit
        let active = state.payment_sessions.values()
            .filter(|s| !s.confirmed)
            .count()
            + state.donation_sessions.values()
                .filter(|s| !s.confirmed)
                .count();
        if active > MAX_ACTIVE_SESSIONS {
            ic_cdk::trap("Too many pending sessions, please try again later");
        }

        let link = state.donation_links.get(&args.link_id)
            .unwrap_or_else(|| ic_cdk::trap("Donation link not found"))
            .clone();

        if !link.active {
            ic_cdk::trap("Donation link is no longer active");
        }

        if args.amount_e8s == 0 {
            ic_cdk::trap("Amount must be greater than 0");
        }

        if !link.tokens.contains(&args.token) {
            ic_cdk::trap("Token not accepted by this donation link");
        }

        // Min amount check removed — donations below minimum are allowed
        // but will be flagged with a warning in the Payment record.
        // This prevents issues with price fluctuations between session start and confirm.

        let don_id = generate_session_id("dsess", state.next_donation_id);
        state.next_donation_id += 1;

        let subaccount = link_id_to_subaccount(&don_id);
        let subaccount_hex = bytes_to_hex(&subaccount);

        let session = DonationSession {
            id: don_id.clone(),
            link_id: args.link_id,
            token: args.token,
            amount_e8s: args.amount_e8s,
            subaccount_hex: subaccount_hex.clone(),
            created_at: now,
            confirmed: false,
            message: if link.allow_message { args.message } else { String::new() },
            payer: Some(msg_caller()),
        };

        state.donation_sessions.insert(don_id, session.clone());

        let address = PaymentAddress {
            owner: ic_cdk::api::canister_self(),
            subaccount_hex,
        };

        StartDonationResult { session, address }
    })
}

#[update]
async fn confirm_donation(args: ConfirmDonationArgs) -> Payment {
    let caller = msg_caller();
    let now = ic_cdk::api::time();

    let (session, link, merchant_data, token_info, payment_id) = STATE.with(|s| {
        let mut state = s.borrow_mut();

        let session = state.donation_sessions.get(&args.donation_id)
            .unwrap_or_else(|| ic_cdk::trap("Donation session not found"))
            .clone();

        if session.confirmed {
            ic_cdk::trap("Donation already confirmed");
        }

        // Validate that the caller is the original donor
        if let Some(payer) = session.payer {
            if payer != caller {
                ic_cdk::trap("Access denied: only the session creator can confirm donation");
            }
        }

        let link = state.donation_links.get(&session.link_id)
            .unwrap_or_else(|| ic_cdk::trap("Donation link not found"))
            .clone();

        let merchant_data = state.merchants.get(&link.merchant)
            .unwrap_or_else(|| ic_cdk::trap("Merchant not found"))
            .clone();

        let token_info = state.token_registry.iter()
            .find(|t| t.symbol == session.token)
            .unwrap_or_else(|| ic_cdk::trap("Unsupported token"))
            .clone();

        let payment_id = format!("pay_{}", state.next_payment_id);
        state.next_payment_id += 1;

        (session, link, merchant_data, token_info, payment_id)
    });

    let subaccount = link_id_to_subaccount(&session.id);
    let message = session.message.clone();
    let payment = credit_and_sweep(
        subaccount, session.amount_e8s, &link.merchant, &merchant_data,
        &token_info, &session.token, payment_id, &session.link_id,
        caller, now, false, message,
    ).await;

    // Mark session as confirmed
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if let Some(s) = state.donation_sessions.get_mut(&args.donation_id) {
            s.confirmed = true;
        }
    });

    // Check if donation is below minimum and add warning
    let mut payment = payment;
    if link.min_amount_e8s > 0 && payment.amount_e8s < session.amount_e8s {
        let existing = payment.warning.clone().unwrap_or_default();
        let min_warn = format!("Donation below declared amount");
        payment.warning = Some(if existing.is_empty() { min_warn } else { format!("{}; {}", existing, min_warn) });
    }
    // Also check if declared amount was below minimum (convert min via prices if different token)
    if link.min_amount_e8s > 0 {
        let adjusted_min = STATE.with(|s| {
            let state = s.borrow();
            let first_tok = link.tokens.first().map(|s| s.as_str()).unwrap_or("ICP");
            if first_tok == session.token {
                link.min_amount_e8s
            } else {
                let first_price = state.token_prices_usd_cents.get(first_tok).copied().unwrap_or(0);
                let pay_price = state.token_prices_usd_cents.get(session.token.as_str()).copied().unwrap_or(0);
                if first_price == 0 || pay_price == 0 { return link.min_amount_e8s; }
                let first_dec = state.token_registry.iter()
                    .find(|t| t.symbol == first_tok).map(|t| t.decimals).unwrap_or(8);
                let pay_dec = state.token_registry.iter()
                    .find(|t| t.symbol == session.token).map(|t| t.decimals).unwrap_or(8);
                let num = link.min_amount_e8s as u128 * first_price as u128 * 10u128.pow(pay_dec as u32);
                let den = pay_price as u128 * 10u128.pow(first_dec as u32);
                if den == 0 { return link.min_amount_e8s; }
                (num / den) as u64
            }
        });
        if session.amount_e8s < adjusted_min {
            let existing = payment.warning.clone().unwrap_or_default();
            let min_warn = format!("Amount below minimum ({} < {})", session.amount_e8s, adjusted_min);
            payment.warning = Some(if existing.is_empty() { min_warn } else { format!("{}; {}", existing, min_warn) });
        }
    }

    // Update payment in state with warning
    if payment.warning.is_some() {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            if let Some(p) = state.payments.get_mut(&payment.id) {
                p.warning = payment.warning.clone();
            }
        });
    }

    emit_log("info", "donation", "Donation confirmed",
        &format!("id: {}, merchant: {}, amount: {} {}, warning: {:?}",
            payment.id, payment.merchant, payment.amount_e8s, payment.token, payment.warning));

    payment
}

// ============================================================
// Shared: credit balances + sweep subaccount
// ============================================================

async fn credit_and_sweep(
    subaccount: [u8; 32],
    expected_amount: u64,
    merchant_principal: &Principal,
    merchant_data: &Merchant,
    token_info: &TokenInfo,
    token: &str,
    payment_id: String,
    link_id: &str,
    caller: Principal,
    now: u64,
    deactivate_link: bool,
    message: String,
) -> Payment {
    let canister_id = ic_cdk::api::canister_self();

    // Step 1: Check balance
    let balance_args = IcrcAccount {
        owner: canister_id,
        subaccount: Some(subaccount.to_vec()),
    };

    let balance_result = ic_cdk::call::Call::unbounded_wait(token_info.ledger_id, "icrc1_balance_of")
        .with_arg(&balance_args)
        .await;

    let balance: u64 = match balance_result {
        Ok(resp) => {
            let nat: Nat = resp.candid::<Nat>()
                .unwrap_or_else(|e| ic_cdk::trap(&format!("Failed to decode balance: {:?}", e)));
            nat_to_u64(&nat)
        }
        Err(e) => ic_cdk::trap(&format!("Failed to query balance: {:?}", e)),
    };

    if balance == 0 {
        ic_cdk::trap("No payment received: subaccount balance is 0");
    }

    // Determine warning and use actual received amount for fee calculation
    let _actual_amount = balance.saturating_sub(token_info.fee); // net of transfer fee
    let warning: Option<String> = if balance < expected_amount {
        Some(format!("Amount below expected: received {} but expected {}", balance, expected_amount))
    } else if balance > expected_amount + token_info.fee {
        Some(format!("Amount above expected: received {} but expected {}", balance, expected_amount))
    } else {
        None
    };

    // Use the smaller of balance and expected for fee split (protect merchant from overpay fees)
    let amount_for_split = if balance >= expected_amount { expected_amount } else { balance };

    // Step 2: Calculate split and credit
    let (merchant_e8s, fee_e8s, referrer_e8s, platform_e8s) = STATE.with(|s| {
        let state = s.borrow();
        calculate_split(amount_for_split, *merchant_principal, &state)
    });

    let (needs_escrow_timer, pending_logs): (Option<Principal>, Vec<(String, String, String, String)>) = STATE.with(|s| {
        let mut state = s.borrow_mut();
        let mut logs: Vec<(String, String, String, String)> = Vec::new();

        *state.merchant_balances
            .entry(*merchant_principal)
            .or_default()
            .entry(token.to_string())
            .or_insert(0) += merchant_e8s;

        *state.platform_balances
            .entry(token.to_string())
            .or_insert(0) += platform_e8s;

        // Escrow-aware referrer crediting
        let mut needs_timer = None;
        if referrer_e8s > 0 {
            if let Some(referrer) = &merchant_data.referrer {
                let referrer_p = *referrer;
                let merchant_p = *merchant_principal;
                let escrow_status = state.referrer_escrows.get(&referrer_p).map(|e| e.status.clone());

                match escrow_status {
                    Some(EscrowStatus::Unlocked) => {
                        // Unlocked: credit directly
                        *state.merchant_balances
                            .entry(referrer_p)
                            .or_default()
                            .entry(token.to_string())
                            .or_insert(0) += referrer_e8s;
                    }
                    Some(EscrowStatus::Expired) => {
                        // Expired: referrer forfeited, funds go to platform
                        *state.platform_balances
                            .entry(token.to_string())
                            .or_insert(0) += referrer_e8s;
                    }
                    Some(EscrowStatus::Frozen) => {
                        // Frozen: add to escrow, track qualifying txns
                        let escrow = state.referrer_escrows.get_mut(&referrer_p).unwrap();
                        *escrow.frozen_balances
                            .entry(token.to_string())
                            .or_insert(0) += referrer_e8s;

                        // Track qualifying transaction (amount > ~$1)
                        if expected_amount >= min_qualifying_amount(token) {
                            let count = escrow.qualifying_txns
                                .entry(merchant_p)
                                .or_insert(0);
                            *count += 1;
                            if *count >= ESCROW_MIN_TXNS
                                && !escrow.qualified_merchants.contains(&merchant_p)
                            {
                                escrow.qualified_merchants.push(merchant_p);
                            }
                            logs.push(("info".into(), "escrow".into(), "Qualifying txn recorded".into(),
                                format!("referrer: {}, merchant: {}, count: {}/{}", referrer_p, merchant_p,
                                    escrow.qualifying_txns.get(&merchant_p).unwrap_or(&0), ESCROW_MIN_TXNS)));
                        }

                        // Check unlock: >= 2 qualified merchants
                        if escrow.qualified_merchants.len() >= ESCROW_MIN_MERCHANTS {
                            // Collect frozen to avoid double borrow
                            let to_release: Vec<(String, u64)> = escrow.frozen_balances
                                .drain().collect();
                            escrow.status = EscrowStatus::Unlocked;

                            let total: u64 = to_release.iter().map(|(_, a)| a).sum();
                            logs.push(("info".into(), "escrow".into(), "Escrow unlocked".into(),
                                format!("referrer: {}, total_released: {}", referrer_p, total)));

                            for (tok, amt) in to_release {
                                *state.merchant_balances
                                    .entry(referrer_p)
                                    .or_default()
                                    .entry(tok)
                                    .or_insert(0) += amt;
                            }
                        }
                    }
                    None => {
                        // First time: create frozen escrow
                        let mut frozen_balances = HashMap::new();
                        frozen_balances.insert(token.to_string(), referrer_e8s);

                        let mut qualifying_txns = HashMap::new();
                        let qualified_merchants = Vec::new();
                        if expected_amount >= min_qualifying_amount(token) {
                            qualifying_txns.insert(merchant_p, 1);
                        }

                        state.referrer_escrows.insert(referrer_p, ReferrerEscrow {
                            status: EscrowStatus::Frozen,
                            frozen_balances,
                            first_referral_at: now,
                            qualifying_txns,
                            qualified_merchants,
                        });

                        logs.push(("info".into(), "escrow".into(), "Escrow created (frozen)".into(),
                            format!("referrer: {}, merchant: {}, amount: {} {}", referrer_p, merchant_p, referrer_e8s, token)));

                        needs_timer = Some(referrer_p);
                    }
                }
            }
        }

        if let Some(m) = state.merchants.get_mut(merchant_principal) {
            m.total_received += merchant_e8s;
            m.payment_count += 1;
        }
        state.total_fees_e8s += fee_e8s;

        if deactivate_link {
            if let Some(l) = state.payment_links.get_mut(link_id) {
                l.active = false;
            }
        }

        (needs_timer, logs)
    });

    // Emit collected logs outside STATE borrow
    for (level, category, message, details) in pending_logs {
        emit_log(&level, &category, &message, &details);
    }

    // Set escrow expiry timer outside of STATE borrow
    if let Some(referrer) = needs_escrow_timer {
        schedule_escrow_timer(referrer, ESCROW_PERIOD_NS);
    }

    // Step 3: Sweep — transfer from subaccount to main account
    let sweep_amount = if balance > token_info.fee { balance - token_info.fee } else { 0 };
    if sweep_amount > 0 {
        let sweep_args = Icrc1TransferArgs {
            from_subaccount: Some(subaccount.to_vec()),
            to: IcrcAccount { owner: canister_id, subaccount: None },
            amount: Nat::from(sweep_amount),
            fee: Some(Nat::from(token_info.fee)),
            memo: None,
            created_at_time: None,
        };

        let sweep_result = ic_cdk::call::Call::unbounded_wait(token_info.ledger_id, "icrc1_transfer")
            .with_arg(&sweep_args)
            .await;

        let sweep_error: Option<String> = match sweep_result {
            Ok(resp) => {
                match resp.candid::<Icrc1TransferResult>() {
                    Ok(Icrc1TransferResult::Ok(_)) => None,
                    Ok(Icrc1TransferResult::Err(e)) => Some(format!("Transfer error: {:?}", e)),
                    Err(e) => Some(format!("Decode error: {:?}", e)),
                }
            }
            Err(e) => Some(format!("Call failed: {:?}", e)),
        };

        if let Some(err) = sweep_error {
            emit_log("error", "payment", "Sweep failed — tokens stranded in subaccount",
                &format!("payment: {}, amount: {}, error: {}", payment_id, sweep_amount, err));
            STATE.with(|s| {
                s.borrow_mut().failed_sweeps.push(FailedSweep {
                    payment_id: payment_id.clone(),
                    subaccount: subaccount.to_vec(),
                    token: token.to_string(),
                    amount: sweep_amount,
                    error: err,
                    created_at: now,
                });
            });
        }
    }

    let payment = Payment {
        id: payment_id.clone(),
        link_id: link_id.to_string(),
        payer: caller,
        merchant: *merchant_principal,
        amount_e8s: balance,
        expected_amount_e8s: expected_amount,
        merchant_amount_e8s: merchant_e8s,
        fee_amount_e8s: fee_e8s,
        referrer_amount_e8s: referrer_e8s,
        platform_amount_e8s: platform_e8s,
        token: token.to_string(),
        status: PaymentStatus::Completed,
        created_at: now,
        message,
        warning,
    };

    STATE.with(|s| {
        s.borrow_mut().payments.insert(payment_id, payment.clone());
    });

    // Fire webhooks asynchronously (best-effort)
    fire_webhooks(merchant_data, &payment);

    payment
}

/// Fire webhook/callback after payment confirmation. Best-effort, errors are logged.
fn fire_webhooks(merchant_data: &Merchant, payment: &Payment) {
    let payment_json = serde_json::json!({
        "event": "payment_confirmed",
        "payment_id": payment.id,
        "merchant": payment.merchant.to_text(),
        "payer": payment.payer.to_text(),
        "amount_e8s": payment.amount_e8s,
        "expected_amount_e8s": payment.expected_amount_e8s,
        "token": payment.token,
        "warning": payment.warning,
        "link_id": payment.link_id,
        "message": payment.message,
        "created_at": payment.created_at,
    });

    // HTTPS webhook
    if let Some(url) = &merchant_data.webhook_url {
        let url = url.clone();
        let body = payment_json.to_string().into_bytes();
        ic_cdk_timers::set_timer(std::time::Duration::from_secs(0), async move {
            let request = CanisterHttpRequestArgs {
                url,
                max_response_bytes: Some(1024),
                method: HttpMethod::get,
                headers: vec![
                    HttpHeader { name: "Content-Type".to_string(), value: "application/json".to_string() },
                    HttpHeader { name: "User-Agent".to_string(), value: "FusionPay-Webhook".to_string() },
                ],
                body: Some(body),
                transform: None,
            };
            let management = Principal::management_canister();
            let _: Result<_, _> = ic_cdk::call::Call::unbounded_wait(management, "http_request")
                .with_arg(&request)
                .await;
        });
    }

    // Inter-canister callback
    if let (Some(canister_id), Some(method)) = (&merchant_data.webhook_canister, &merchant_data.webhook_method) {
        let cid = *canister_id;
        let method = method.clone();
        let payment_clone = payment.clone();
        ic_cdk_timers::set_timer(std::time::Duration::from_secs(0), async move {
            let _: Result<_, _> = ic_cdk::call::Call::unbounded_wait(cid, &method)
                .with_arg(&payment_clone)
                .await;
        });
    }
}

// ============================================================
// Balances & Withdraw
// ============================================================

#[query]
fn get_balances() -> Vec<BalanceInfo> {
    let caller = msg_caller();
    STATE.with(|s| {
        let state = s.borrow();
        let available = state.merchant_balances.get(&caller);
        let frozen = state.referrer_escrows.get(&caller)
            .filter(|e| e.status == EscrowStatus::Frozen)
            .map(|e| &e.frozen_balances);

        let mut tokens: HashSet<String> = HashSet::new();
        if let Some(a) = available { tokens.extend(a.keys().cloned()); }
        if let Some(f) = frozen { tokens.extend(f.keys().cloned()); }

        tokens.into_iter().map(|tok| {
            BalanceInfo {
                available: available.and_then(|a| a.get(&tok)).copied().unwrap_or(0),
                frozen: frozen.and_then(|f| f.get(&tok)).copied().unwrap_or(0),
                token: tok,
            }
        }).collect()
    })
}

/// WARNING: There are no withdrawal limits. Users are responsible for their own account security.
/// Storing large amounts on-platform is not recommended — withdraw regularly.
#[update]
async fn withdraw(args: WithdrawArgs) -> WithdrawResult {
    let caller = msg_caller();

    let (token_info, available) = STATE.with(|s| {
        let state = s.borrow();

        let token_info = state.token_registry.iter()
            .find(|t| t.symbol == args.token)
            .unwrap_or_else(|| ic_cdk::trap("Unsupported token"))
            .clone();

        let available = state.merchant_balances
            .get(&caller)
            .and_then(|m| m.get(&args.token))
            .copied()
            .unwrap_or(0);

        (token_info, available)
    });

    if args.amount == 0 {
        ic_cdk::trap("Amount must be > 0");
    }
    if args.amount > available {
        ic_cdk::trap("Insufficient balance");
    }
    if args.amount <= token_info.fee {
        ic_cdk::trap("Amount must exceed transfer fee");
    }

    // Deduct balance and record pending withdrawal atomically (before await)
    let withdrawal_id = STATE.with(|s| {
        let mut state = s.borrow_mut();

        // Deduct balance
        *state.merchant_balances
            .get_mut(&caller).unwrap()
            .get_mut(&args.token).unwrap() -= args.amount;

        // Record pending withdrawal so post_upgrade can refund if canister crashes
        let wid = format!("w_{}", state.next_withdrawal_id);
        state.next_withdrawal_id += 1;
        state.pending_withdrawals.insert(wid.clone(), PendingWithdrawal {
            caller,
            token: args.token.clone(),
            amount: args.amount,
            created_at: ic_cdk::api::time(),
        });
        wid
    });

    emit_log("info", "withdrawal", "Withdrawal initiated",
        &format!("id: {}, caller: {}, token: {}, amount: {}", withdrawal_id, caller, args.token, args.amount));

    let transfer_args = Icrc1TransferArgs {
        from_subaccount: None,
        to: IcrcAccount { owner: args.to_principal, subaccount: args.to_subaccount.clone() },
        amount: Nat::from(args.amount - token_info.fee),
        fee: Some(Nat::from(token_info.fee)),
        memo: None,
        created_at_time: None,
    };

    let result = ic_cdk::call::Call::unbounded_wait(token_info.ledger_id, "icrc1_transfer")
        .with_arg(&transfer_args)
        .await
        .map_err(|e| format!("Inter-canister call failed: {:?}", e))
        .and_then(|resp| resp.candid::<Icrc1TransferResult>()
            .map_err(|e| format!("Candid decode failed: {:?}", e)));

    match result {
        Ok(Icrc1TransferResult::Ok(block_index)) => {
            let idx = nat_to_u64(&block_index);
            let net_amount = args.amount - token_info.fee;
            let now = ic_cdk::api::time();
            // Transfer succeeded — remove pending record and create withdrawal payment record
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                state.pending_withdrawals.remove(&withdrawal_id);

                // Create a Payment record so withdrawals show in recent transactions
                let pay_id = format!("pay_{}", state.next_payment_id);
                state.next_payment_id += 1;
                let payment = Payment {
                    id: pay_id.clone(),
                    merchant: caller,
                    payer: caller,
                    amount_e8s: net_amount,
                    expected_amount_e8s: args.amount,
                    token: args.token.clone(),
                    status: PaymentStatus::Withdrawal,
                    created_at: now,
                    link_id: String::new(),
                    message: format!("Withdrawal to {}", args.to_principal),
                    warning: None,
                    fee_amount_e8s: token_info.fee,
                    platform_amount_e8s: 0,
                    referrer_amount_e8s: 0,
                    merchant_amount_e8s: net_amount,
                };
                state.payments.insert(pay_id, payment);
            });
            emit_log("info", "withdrawal", "Withdrawal completed",
                &format!("id: {}, caller: {}, token: {}, amount: {}, block_index: {}",
                    withdrawal_id, caller, args.token, net_amount, idx));
            WithdrawResult {
                block_index: idx,
                token: args.token,
                amount: net_amount,
            }
        }
        _ => {
            // Transfer failed — refund balance and remove pending record
            STATE.with(|s| {
                let mut state = s.borrow_mut();
                state.pending_withdrawals.remove(&withdrawal_id);
                *state.merchant_balances
                    .entry(caller)
                    .or_default()
                    .entry(args.token.clone())
                    .or_insert(0) += args.amount;
            });
            emit_log("error", "withdrawal", "Withdrawal failed, balance refunded",
                &format!("id: {}, caller: {}, token: {}, amount: {}", withdrawal_id, caller, args.token, args.amount));
            ic_cdk::trap("Withdrawal transfer failed");
        }
    }
}

fn nat_to_u64(n: &Nat) -> u64 {
    use num_traits::ToPrimitive;
    n.0.to_u64().unwrap_or_else(|| ic_cdk::trap("Amount exceeds u64 maximum"))
}

// ============================================================
// Stats & Dashboard
// ============================================================

#[query]
fn get_merchant_stats() -> MerchantStats {
    let principal = msg_caller();
    STATE.with(|s| {
        let state = s.borrow();
        let merchant = state.merchants.get(&principal)
            .unwrap_or_else(|| ic_cdk::trap("Not registered"));

        let payments: Vec<Payment> = state.payments.values()
            .filter(|p| p.merchant == principal)
            .cloned()
            .collect();

        let links: Vec<PaymentLink> = state.payment_links.values()
            .filter(|l| l.merchant == principal)
            .cloned()
            .collect();

        MerchantStats {
            total_received_e8s: merchant.total_received,
            payment_count: merchant.payment_count,
            payments,
            links,
        }
    })
}

#[query]
fn get_platform_stats() -> PlatformStats {
    STATE.with(|s| {
        let state = s.borrow();
        let total_volume: u64 = state.payments.values()
            .filter(|p| p.status == PaymentStatus::Completed)
            .map(|p| p.amount_e8s)
            .sum();

        PlatformStats {
            total_merchants: state.merchants.len() as u64,
            total_payments: state.payments.values()
                .filter(|p| p.status == PaymentStatus::Completed)
                .count() as u64,
            total_volume_e8s: total_volume,
            total_fees_e8s: state.total_fees_e8s,
        }
    })
}

#[query]
fn get_referral_code() -> String {
    msg_caller().to_text()
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct ReferralInfo {
    pub merchant_principal: Principal,
    pub merchant_name: String,
    pub registered_at: u64,
    pub total_earned_e8s: u64,
    pub earned_by_token: Vec<(String, u64)>,
    pub status: String,
    pub escrow_status: String,
    pub qualified_merchant_count: u64,
    pub qualifying_txns_this_merchant: u64,
    pub escrow_expires_at: Option<u64>,
}

#[query]
fn get_my_referrals() -> Vec<ReferralInfo> {
    let caller = msg_caller();
    let now = ic_cdk::api::time();

    STATE.with(|s| {
        let state = s.borrow();
        let escrow = state.referrer_escrows.get(&caller);

        state.merchants.values()
            .filter(|m| m.referrer == Some(caller))
            .map(|m| {
                let mut earned_map: HashMap<String, u64> = HashMap::new();
                for p in state.payments.values()
                    .filter(|p| p.merchant == m.principal && matches!(p.status, PaymentStatus::Completed))
                {
                    *earned_map.entry(p.token.clone()).or_insert(0) += p.referrer_amount_e8s;
                }
                let earned: u64 = earned_map.values().sum();
                let earned_by_token: Vec<(String, u64)> = earned_map.into_iter().collect();

                let age_ns = now.saturating_sub(m.registered_at);
                let status = if age_ns < REFERRAL_HIGH_PERIOD_NS {
                    "high".to_string()
                } else if age_ns < REFERRAL_TOTAL_PERIOD_NS {
                    "low".to_string()
                } else {
                    "expired".to_string()
                };

                let (escrow_status, qualified_count, txns_this, expires_at) = match escrow {
                    Some(e) => {
                        let s = match e.status {
                            EscrowStatus::Frozen => "frozen",
                            EscrowStatus::Unlocked => "unlocked",
                            EscrowStatus::Expired => "expired",
                        };
                        let txns = e.qualifying_txns.get(&m.principal).copied().unwrap_or(0);
                        let expires = if e.status == EscrowStatus::Frozen {
                            Some(e.first_referral_at + ESCROW_PERIOD_NS)
                        } else {
                            None
                        };
                        (s.to_string(), e.qualified_merchants.len() as u64, txns, expires)
                    }
                    None => ("none".to_string(), 0, 0, None),
                };

                ReferralInfo {
                    merchant_principal: m.principal,
                    merchant_name: m.name.clone(),
                    registered_at: m.registered_at,
                    total_earned_e8s: earned,
                    earned_by_token,
                    status,
                    escrow_status,
                    qualified_merchant_count: qualified_count,
                    qualifying_txns_this_merchant: txns_this,
                    escrow_expires_at: expires_at,
                }
            })
            .collect()
    })
}

#[query]
fn get_payment_history(limit: u64) -> Vec<Payment> {
    let principal = msg_caller();
    let capped = limit.min(500) as usize;
    STATE.with(|s| {
        let state = s.borrow();
        let mut payments: Vec<&Payment> = state.payments.values()
            .filter(|p| p.merchant == principal || p.payer == principal)
            .collect();
        payments.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        payments.into_iter()
            .take(capped)
            .cloned()
            .collect()
    })
}

// ============================================================
// Update merchant profile
// ============================================================

#[update]
fn update_merchant(args: UpdateMerchantArgs) -> Merchant {
    validate_len("name", &args.name, 100);
    validate_len("description", &args.description, 1000);
    validate_len("category", &args.category, 50);
    validate_len("website", &args.website, 200);
    if args.features.len() > 10 { ic_cdk::trap("Too many features (max 10)"); }
    for f in &args.features { validate_len("feature", f, 50); }

    let principal = msg_caller();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        let merchant = state.merchants.get_mut(&principal)
            .unwrap_or_else(|| ic_cdk::trap("Not registered"));
        merchant.name = args.name;
        merchant.description = args.description;
        merchant.category = args.category;
        merchant.website = args.website;
        merchant.features = args.features;
        merchant.webhook_url = args.webhook_url;
        merchant.webhook_canister = args.webhook_canister;
        merchant.webhook_method = args.webhook_method;
        merchant.clone()
    })
}

// ============================================================
// Admin endpoints (platform_wallet only)
// ============================================================

fn is_admin(caller: Principal, state: &State) -> bool {
    state.platform_wallet.map_or(false, |w| w == caller)
        || state.admins.contains(&caller)
}

fn assert_admin() {
    let caller = msg_caller();
    STATE.with(|s| {
        let state = s.borrow();
        if !is_admin(caller, &state) {
            ic_cdk::trap("Access denied: admin only");
        }
    });
}

#[query]
fn admin_check() -> bool {
    let caller = msg_caller();
    STATE.with(|s| {
        let state = s.borrow();
        is_admin(caller, &state)
    })
}

#[update]
fn admin_add_admin(new_admin: Principal) {
    let caller = msg_caller();
    assert_admin();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        if !state.admins.contains(&new_admin) {
            state.admins.push(new_admin);
        }
    });
    emit_log("warn", "admin", "Admin added", &format!("new_admin: {}, by: {}", new_admin, caller));
}

#[update]
fn admin_remove_admin(admin_to_remove: Principal) {
    let caller = msg_caller();
    assert_admin();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        // Cannot remove platform_wallet
        if state.platform_wallet == Some(admin_to_remove) {
            ic_cdk::trap("Cannot remove platform wallet from admins");
        }
        // Must keep at least one admin
        let total_admins = state.admins.len()
            + if state.platform_wallet.is_some() { 1 } else { 0 };
        if total_admins <= 1 {
            ic_cdk::trap("Cannot remove the last admin");
        }
        state.admins.retain(|a| *a != admin_to_remove);
    });
    emit_log("warn", "admin", "Admin removed", &format!("removed: {}, by: {}", admin_to_remove, caller));
}

#[query]
fn admin_get_admins() -> Vec<Principal> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        let mut list = state.admins.clone();
        if let Some(w) = state.platform_wallet {
            if !list.contains(&w) {
                list.insert(0, w);
            }
        }
        list
    })
}

#[query]
fn admin_get_all_merchants() -> Vec<Merchant> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        state.merchants.values().map(|m| {
            let mut mc = m.clone();
            mc.avatar = None;
            mc
        }).collect()
    })
}

#[query]
fn admin_get_all_payments(limit: u64, offset: u64) -> Vec<Payment> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        let mut payments: Vec<&Payment> = state.payments.values().collect();
        payments.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        payments.into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .cloned()
            .collect()
    })
}

#[query]
fn admin_get_all_links() -> Vec<PaymentLink> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        state.payment_links.values().cloned().collect()
    })
}

#[query]
fn admin_get_all_donation_links() -> Vec<DonationLink> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        state.donation_links.values().cloned().collect()
    })
}

#[query]
fn admin_get_platform_balances() -> Vec<(String, u64)> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        state.platform_balances.iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    })
}

#[query]
fn admin_get_merchant_detail(merchant_principal: Principal) -> AdminMerchantDetail {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        let merchant = state.merchants.get(&merchant_principal)
            .unwrap_or_else(|| ic_cdk::trap("Merchant not found"))
            .clone();

        let links: Vec<PaymentLink> = state.payment_links.values()
            .filter(|l| l.merchant == merchant_principal)
            .cloned()
            .collect();

        let donation_links: Vec<DonationLink> = state.donation_links.values()
            .filter(|l| l.merchant == merchant_principal)
            .cloned()
            .collect();

        let payments: Vec<Payment> = state.payments.values()
            .filter(|p| p.merchant == merchant_principal)
            .cloned()
            .collect();

        let balances: Vec<(String, u64)> = state.merchant_balances
            .get(&merchant_principal)
            .map(|b| b.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default();

        AdminMerchantDetail {
            merchant,
            links,
            donation_links,
            payments,
            balances,
        }
    })
}

#[query]
fn admin_get_logs(offset: u64, limit: u64) -> Vec<LogEntry> {
    assert_admin();
    STATE.with(|s| {
        let state = s.borrow();
        state.logs.iter()
            .rev()
            .skip(offset as usize)
            .take(limit.min(500) as usize)
            .cloned()
            .collect()
    })
}

// ============================================================
// Admin: failed sweeps
// ============================================================

#[query]
fn admin_get_failed_sweeps() -> Vec<FailedSweep> {
    assert_admin();
    STATE.with(|s| s.borrow().failed_sweeps.clone())
}

#[update]
async fn admin_retry_sweep(index: u64) -> bool {
    assert_admin();

    let sweep_info = STATE.with(|s| {
        let state = s.borrow();
        state.failed_sweeps.get(index as usize).cloned()
    }).unwrap_or_else(|| ic_cdk::trap("Failed sweep not found at given index"));

    let token_info = STATE.with(|s| {
        let state = s.borrow();
        state.token_registry.iter()
            .find(|t| t.symbol == sweep_info.token)
            .unwrap_or_else(|| ic_cdk::trap("Token not found"))
            .clone()
    });

    let canister_id = ic_cdk::api::canister_self();
    let mut subaccount = [0u8; 32];
    subaccount.copy_from_slice(&sweep_info.subaccount);

    // Check current balance on the subaccount
    let balance_args = IcrcAccount {
        owner: canister_id,
        subaccount: Some(subaccount.to_vec()),
    };

    let balance: u64 = match ic_cdk::call::Call::unbounded_wait(token_info.ledger_id, "icrc1_balance_of")
        .with_arg(&balance_args)
        .await
    {
        Ok(resp) => nat_to_u64(&resp.candid::<Nat>().unwrap_or_else(|e| ic_cdk::trap(&format!("Decode error: {:?}", e)))),
        Err(e) => ic_cdk::trap(&format!("Balance query failed: {:?}", e)),
    };

    if balance <= token_info.fee {
        // Nothing to sweep, remove the record
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            if (index as usize) < state.failed_sweeps.len() {
                state.failed_sweeps.remove(index as usize);
            }
        });
        emit_log("info", "admin", "Failed sweep cleared (no balance)", &format!("payment: {}", sweep_info.payment_id));
        return true;
    }

    let sweep_amount = balance - token_info.fee;
    let transfer_args = Icrc1TransferArgs {
        from_subaccount: Some(subaccount.to_vec()),
        to: IcrcAccount { owner: canister_id, subaccount: None },
        amount: Nat::from(sweep_amount),
        fee: Some(Nat::from(token_info.fee)),
        memo: None,
        created_at_time: None,
    };

    match ic_cdk::call::Call::unbounded_wait(token_info.ledger_id, "icrc1_transfer")
        .with_arg(&transfer_args)
        .await
    {
        Ok(resp) => match resp.candid::<Icrc1TransferResult>() {
            Ok(Icrc1TransferResult::Ok(_)) => {
                STATE.with(|s| {
                    let mut state = s.borrow_mut();
                    if (index as usize) < state.failed_sweeps.len() {
                        state.failed_sweeps.remove(index as usize);
                    }
                });
                emit_log("info", "admin", "Failed sweep retried successfully",
                    &format!("payment: {}, amount: {}", sweep_info.payment_id, sweep_amount));
                true
            }
            _ => {
                emit_log("error", "admin", "Sweep retry failed", &format!("payment: {}", sweep_info.payment_id));
                false
            }
        },
        Err(_) => {
            emit_log("error", "admin", "Sweep retry call failed", &format!("payment: {}", sweep_info.payment_id));
            false
        }
    }
}

#[query]
fn admin_get_total_log_count() -> u64 {
    assert_admin();
    STATE.with(|s| s.borrow().total_log_count)
}

// ============================================================
// Escrow status (public)
// ============================================================

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct EscrowStatusInfo {
    pub status: String,
    pub frozen_balances: Vec<(String, u64)>,
    pub days_remaining: Option<u64>,
    pub qualified_merchant_count: u64,
    pub required_merchant_count: u64,
    pub required_txns_per_merchant: u64,
    pub qualifying_txns: Vec<(Principal, u64)>,
}

#[query]
fn get_escrow_status() -> Option<EscrowStatusInfo> {
    let caller = msg_caller();
    let now = ic_cdk::api::time();
    STATE.with(|s| {
        let state = s.borrow();
        state.referrer_escrows.get(&caller).map(|escrow| {
            let status_str = match escrow.status {
                EscrowStatus::Frozen => "frozen",
                EscrowStatus::Unlocked => "unlocked",
                EscrowStatus::Expired => "expired",
            };
            let days_remaining = if escrow.status == EscrowStatus::Frozen {
                let expires_at = escrow.first_referral_at + ESCROW_PERIOD_NS;
                if expires_at > now {
                    Some((expires_at - now) / (24 * 60 * 60 * 1_000_000_000))
                } else {
                    Some(0)
                }
            } else {
                None
            };
            EscrowStatusInfo {
                status: status_str.to_string(),
                frozen_balances: escrow.frozen_balances.iter().map(|(k, v)| (k.clone(), *v)).collect(),
                days_remaining,
                qualified_merchant_count: escrow.qualified_merchants.len() as u64,
                required_merchant_count: ESCROW_MIN_MERCHANTS as u64,
                required_txns_per_merchant: ESCROW_MIN_TXNS,
                qualifying_txns: escrow.qualifying_txns.iter().map(|(k, v)| (*k, *v)).collect(),
            }
        })
    })
}

// ============================================================
// Price oracle via HTTPS outcall (CoinGecko)
// ============================================================

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct HttpResponse {
    pub status: candid::Nat,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

#[derive(CandidType, Clone, Debug)]
pub struct CanisterHttpRequestArgs {
    pub url: String,
    pub max_response_bytes: Option<u64>,
    pub method: HttpMethod,
    pub headers: Vec<HttpHeader>,
    pub body: Option<Vec<u8>>,
    pub transform: Option<TransformContext>,
}

#[derive(CandidType, Clone, Debug)]
pub struct TransformContext {
    pub function: TransformFunc,
    pub context: Vec<u8>,
}

#[derive(CandidType, Clone, Debug)]
pub struct TransformFunc {
    pub principal: Principal,
    pub method: String,
}

#[derive(CandidType, Clone, Debug)]
pub enum HttpMethod {
    #[allow(non_camel_case_types)]
    get,
}

/// Manually trigger a price refresh. Returns prices or debug info.
#[update]
async fn refresh_token_prices() -> Vec<(String, u64)> {
    let url = "https://api.coingecko.com/api/v3/simple/price?ids=internet-computer,bitcoin,ethereum,usd-coin&vs_currencies=usd";

    let request = CanisterHttpRequestArgs {
        url: url.to_string(),
        max_response_bytes: Some(2048),
        method: HttpMethod::get,
        headers: vec![HttpHeader {
            name: "User-Agent".to_string(),
            value: "FusionPay-Canister".to_string(),
        }],
        body: None,
        transform: None,
    };

    let management_canister = Principal::management_canister();
    let call_result = ic_cdk::call::Call::unbounded_wait(management_canister, "http_request")
        .with_arg(&request)
        .await;

    match call_result {
        Ok(resp) => {
            match resp.candid::<(HttpResponse,)>() {
                Ok((http_resp,)) => {
                    let status = nat_to_u64(&http_resp.status);
                    if let Ok(body_str) = String::from_utf8(http_resp.body.clone()) {
                        emit_log("info", "prices", "HTTP response received",
                            &format!("status: {}, body: {}", status, &body_str[..body_str.len().min(200)]));

                        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body_str) {
                            let mappings = [
                                ("internet-computer", "ICP"),
                                ("bitcoin", "ckBTC"),
                                ("ethereum", "ckETH"),
                                ("usd-coin", "ckUSDC"),
                            ];
                            let now = ic_cdk::api::time();
                            STATE.with(|s| {
                                let mut state = s.borrow_mut();
                                for (cg_id, symbol) in &mappings {
                                    if let Some(price) = json.get(cg_id)
                                        .and_then(|v| v.get("usd"))
                                        .and_then(|v| v.as_f64())
                                    {
                                        let cents = (price * 100.0) as u64;
                                        state.token_prices_usd_cents.insert(symbol.to_string(), cents);
                                    }
                                }
                                state.prices_updated_at = now;
                            });
                        } else {
                            emit_log("error", "prices", "JSON parse failed", &body_str[..body_str.len().min(200)]);
                        }
                    } else {
                        emit_log("error", "prices", "Body not UTF8", &format!("status: {}, len: {}", status, http_resp.body.len()));
                    }
                }
                Err(e) => {
                    emit_log("error", "prices", "Candid decode failed", &format!("{:?}", e));
                }
            }
        }
        Err(e) => {
            emit_log("error", "prices", "HTTPS outcall failed", &format!("{:?}", e));
        }
    }

    STATE.with(|s| {
        s.borrow().token_prices_usd_cents.iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    })
}

/// Admin can manually set token prices (as fallback)
#[update]
fn admin_set_token_prices(prices: Vec<(String, u64)>) {
    assert_admin();
    let now = ic_cdk::api::time();
    STATE.with(|s| {
        let mut state = s.borrow_mut();
        for (token, price_cents) in &prices {
            state.token_prices_usd_cents.insert(token.clone(), *price_cents);
        }
        state.prices_updated_at = now;
    });
    emit_log("info", "admin", "Token prices set manually", &format!("{:?}", prices));
}

/// Get cached token prices
#[query]
fn get_token_prices() -> Vec<(String, u64)> {
    STATE.with(|s| {
        let state = s.borrow();
        state.token_prices_usd_cents.iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    })
}

#[derive(CandidType, Serialize, Deserialize, Clone, Debug)]
pub struct MerchantReceivedUsd {
    pub total_usd_cents: u64,
    pub by_token: Vec<(String, u64, u64)>, // (token, amount_native, usd_cents)
}

/// Get merchant's total received converted to USD using cached prices.
#[query]
fn get_total_received_usd() -> MerchantReceivedUsd {
    let caller = msg_caller();
    STATE.with(|s| {
        let state = s.borrow();
        if !state.merchants.contains_key(&caller) {
            ic_cdk::trap("Not registered");
        }

        // Collect earnings by token from payment history
        let mut by_token_map: HashMap<String, u64> = HashMap::new();
        for p in state.payments.values() {
            if p.merchant == caller && p.status == PaymentStatus::Completed {
                *by_token_map.entry(p.token.clone()).or_insert(0) += p.merchant_amount_e8s;
            }
        }

        let mut total_usd_cents: u64 = 0;
        let mut by_token: Vec<(String, u64, u64)> = Vec::new();

        for (token, amount) in &by_token_map {
            let decimals = state.token_registry.iter()
                .find(|t| &t.symbol == token)
                .map(|t| t.decimals)
                .unwrap_or(8);
            let price_cents = state.token_prices_usd_cents.get(token).copied().unwrap_or(0);

            // Convert: amount * price_cents / 10^decimals
            // Use u128 to avoid overflow
            let usd_cents = if price_cents > 0 {
                let divisor = 10u128.pow(decimals as u32);
                ((*amount as u128) * (price_cents as u128) / divisor) as u64
            } else {
                0
            };

            total_usd_cents += usd_cents;
            by_token.push((token.clone(), *amount, usd_cents));
        }

        MerchantReceivedUsd { total_usd_cents, by_token }
    })
}

// ============================================================
// Candid export
// ============================================================

ic_cdk::export_candid!();
