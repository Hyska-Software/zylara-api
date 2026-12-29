//! Credit unit helpers.
//!
//! One credit represents `credit_value_micro_usd` micro-USD of provider list
//! cost (930 micro-USD = US$ 0.93 per 1,000 credits). Amounts are stored as
//! integer micro-credits (`1 credit = 1_000_000 micro-credits`) so fractional
//! per-request charges stay exact.

/// Micro-credits in one whole credit.
pub const MICRO_PER_CREDIT: i64 = 1_000_000;
/// Legacy balance conversion: US$ 1.00 (1,000,000 micro-USD) -> 800 credits.
/// In micro units each legacy micro-USD becomes 800 micro-credits.
pub const LEGACY_MICRO_CREDITS_PER_MICRO_USD: i64 = 800;
/// Maximum monthly limit / low-balance threshold accepted by the API (credits).
pub const MAX_LIMIT_CREDITS: i64 = 100_000_000;
pub const MAX_LIMIT_CREDIT_MICROS: i64 = MAX_LIMIT_CREDITS * MICRO_PER_CREDIT;
/// Default low-balance alert threshold: 1,000 credits.
pub const DEFAULT_LOW_BALANCE_THRESHOLD_CREDITS: i64 = 1_000;
pub const DEFAULT_LOW_BALANCE_THRESHOLD_CREDIT_MICROS: i64 =
    DEFAULT_LOW_BALANCE_THRESHOLD_CREDITS * MICRO_PER_CREDIT;

fn clamp_i64(value: i128) -> i64 {
    value.clamp(0, i64::MAX as i128) as i64
}

/// Converts whole credits to micro-credits.
pub fn credits_to_micro_credits(credits: i64) -> i64 {
    clamp_i64(i128::from(credits.max(0)) * i128::from(MICRO_PER_CREDIT))
}

/// Converts a legacy micro-USD amount to micro-credits at the migration rate.
pub fn legacy_micro_usd_to_credit_micros(legacy_micro_usd: i64) -> i64 {
    clamp_i64(i128::from(legacy_micro_usd) * i128::from(LEGACY_MICRO_CREDITS_PER_MICRO_USD))
}

/// Provider cost (micro-USD) -> charged micro-credits, rounding half up.
pub fn credit_micros_from_provider_micros_round(
    provider_micro_usd: i64,
    credit_value_micro_usd: i64,
) -> i64 {
    let denom = i128::from(credit_value_micro_usd.max(1));
    let numerator = i128::from(provider_micro_usd.max(0)) * i128::from(MICRO_PER_CREDIT);
    clamp_i64((numerator + denom / 2) / denom)
}

/// Provider cost (micro-USD) -> micro-credits, rounding up (holds and minima).
pub fn credit_micros_from_provider_micros_ceil(
    provider_micro_usd: i64,
    credit_value_micro_usd: i64,
) -> i64 {
    let value = provider_micro_usd.max(0);
    if value == 0 {
        return 0;
    }
    let denom = i128::from(credit_value_micro_usd.max(1));
    let numerator = i128::from(value) * i128::from(MICRO_PER_CREDIT);
    clamp_i64((numerator + denom - 1) / denom)
}

/// Micro-credits -> provider cost (micro-USD), rounding down. Used to turn the
/// spendable credit balance into a conservative provider-cost budget.
pub fn provider_micros_from_credit_micros_floor(
    credit_micros: i64,
    credit_value_micro_usd: i64,
) -> i64 {
    let numerator = i128::from(credit_micros.max(0)) * i128::from(credit_value_micro_usd.max(1));
    clamp_i64(numerator / i128::from(MICRO_PER_CREDIT))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_credits_convert_to_exact_micro_credits() {
        assert_eq!(credits_to_micro_credits(8_000), 8_000_000_000);
        assert_eq!(credits_to_micro_credits(83_000), 83_000_000_000);
        assert_eq!(credits_to_micro_credits(0), 0);
    }

    #[test]
    fn provider_cost_converts_at_930_micro_usd_per_credit() {
        // US$ 7.44 of provider cost consumes 8,000 credits.
        assert_eq!(credit_micros_from_provider_micros_round(7_440_000, 930), 8_000_000_000);
        // 3 micro-USD = 0.0032258 credits = 3,225.806 micro-credits.
        assert_eq!(credit_micros_from_provider_micros_round(3, 930), 3_226);
        assert_eq!(credit_micros_from_provider_micros_ceil(3, 930), 3_226);
        assert_eq!(credit_micros_from_provider_micros_round(0, 930), 0);
        assert_eq!(credit_micros_from_provider_micros_ceil(0, 930), 0);
    }

    #[test]
    fn spendable_credit_budget_never_rounds_up() {
        // 8,000 credits buy US$ 7.44 of provider cost.
        assert_eq!(provider_micros_from_credit_micros_floor(8_000_000_000, 930), 7_440_000);
        // One micro-credit is worth less than one micro-USD of provider cost.
        assert_eq!(provider_micros_from_credit_micros_floor(1, 930), 0);
        assert_eq!(provider_micros_from_credit_micros_floor(1_076, 930), 1);
    }

    #[test]
    fn ceil_hold_never_exceeds_spendable_balance() {
        for credits in [1_i64, 7, 999, 8_000, 20_500, 83_000] {
            let balance = credits_to_micro_credits(credits);
            let budget = provider_micros_from_credit_micros_floor(balance, 930);
            let hold = credit_micros_from_provider_micros_ceil(budget, 930);
            assert!(hold <= balance, "credits={credits} hold={hold} balance={balance}");
        }
    }

    #[test]
    fn legacy_conversion_uses_800_credits_per_dollar() {
        // US$ 10.00 legacy = 10,000,000 micro-USD -> 8,000 credits.
        assert_eq!(legacy_micro_usd_to_credit_micros(10_000_000), 8_000_000_000);
        // US$ 1.00 legacy -> 800 credits.
        assert_eq!(legacy_micro_usd_to_credit_micros(1_000_000), 800_000_000);
    }
}
