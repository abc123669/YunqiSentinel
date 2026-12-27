#[derive(Debug, Clone, Copy)]
pub struct GovernanceParameters {
    pub cluster_cap: f64,
    pub fed_tau: f64,
    pub trust_baseline: f64,
    pub recovery_max: f64,
    pub recovery_half_sat_hours: f64,
    pub clean_gate_days: i64,
    pub w_fed: f64,
    pub w_local: f64,
    pub w_evasion: f64,
    pub w_vel: f64,
    pub recidivism_step: f64,
    pub recidivism_max_count: i32,
    pub recidivism_cap: f64,
    pub overturn_rate_threshold: f64,
    pub min_adjudicated_for_breaker: i32,
    pub eigen_trust_damping: f64,
    pub maturity_ramp_days: f64,
}

impl GovernanceParameters {
    pub const DEFAULT_W_FED: f64 = 0.55;
    pub const DEFAULT_W_LOCAL: f64 = 0.25;

    pub const DEFAULT: Self = Self {
        cluster_cap: 26.0,
        fed_tau: 45.0,
        trust_baseline: 75.0,
        recovery_max: 25.0,
        recovery_half_sat_hours: 40.0,
        clean_gate_days: 14,
        w_fed: 0.55,
        w_local: 0.25,
        w_evasion: 0.15,
        w_vel: 0.05,
        recidivism_step: 0.25,
        recidivism_max_count: 4,
        recidivism_cap: 2.0,
        overturn_rate_threshold: 0.20,
        min_adjudicated_for_breaker: 10,
        eigen_trust_damping: 0.20,
        maturity_ramp_days: 30.0,
    };
}

impl Default for GovernanceParameters {
    fn default() -> Self {
        Self::DEFAULT
    }
}
