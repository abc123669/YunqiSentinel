use crate::models::CircuitBreakerVerdict;
use crate::risk::params::GovernanceParameters;
use std::collections::{HashMap, HashSet};

const WILSON_Z_95: f64 = 1.96;
const NEUTRAL_APPEAL_PRIOR: f64 = 0.75;

pub const COLD_START_PRIOR_UPHELD: f64 = 3.0;
pub const COLD_START_PRIOR_TOTAL: f64 = 5.0;
pub const COLD_START_MIN_ADJUDICATED: i32 = 5;
pub const WILSON_FULL_TRANSITION_ADJUDICATED: i32 = 10;

#[derive(Debug, Clone)]
pub struct RecusalDecision {
    pub must_recuse_reporter_cluster: bool,
    pub escalate_to_stewards: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct CredibilityGovernanceEngine {
    params: GovernanceParameters,
}

impl CredibilityGovernanceEngine {
    pub fn new(params: GovernanceParameters) -> Self {
        Self { params }
    }

    pub fn parameters(&self) -> &GovernanceParameters {
        &self.params
    }

    pub fn wilson_lower_bound(&self, upheld: i32, total: i32) -> f64 {
        if total <= 0 {
            return 0.0;
        }
        let clamped_upheld = upheld.clamp(0, total);
        let n = total as f64;
        let p = (clamped_upheld as f64) / n;
        let z2 = WILSON_Z_95 * WILSON_Z_95;
        let denom = 1.0 + z2 / n;
        let center = p + z2 / (2.0 * n);
        let margin = WILSON_Z_95 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt();
        ((center - margin) / denom).clamp(0.0, 1.0)
    }

    pub fn compute_eigen_trust(
        &self,
        server_ids: &[String],
        corroboration_matrix: &HashMap<String, HashMap<String, f64>>,
        stewards: &HashSet<String>,
        iterations: usize,
    ) -> HashMap<String, f64> {
        let mut nodes = Vec::new();
        let mut seen = HashSet::new();
        for id in server_ids {
            if !id.trim().is_empty() && seen.insert(id.clone()) {
                nodes.push(id.clone());
            }
        }
        let n = nodes.len();
        if n == 0 {
            return HashMap::new();
        }
        let mut index_by_id = HashMap::with_capacity(n * 2);
        for (i, id) in nodes.iter().enumerate() {
            index_by_id.insert(id.as_str(), i);
        }

        let mut steward_indices = HashSet::new();
        for s in stewards {
            if let Some(&idx) = index_by_id.get(s.as_str()) {
                steward_indices.insert(idx);
            }
        }

        let mut p = vec![0.0_f64; n];
        if !steward_indices.is_empty() {
            let weight = 1.0 / (steward_indices.len() as f64);
            for &idx in &steward_indices {
                p[idx] = weight;
            }
        } else {
            let uniform = 1.0 / (n as f64);
            p.fill(uniform);
        }

        let mut c_matrix = vec![vec![0.0_f64; n]; n];
        for i in 0..n {
            let row = corroboration_matrix.get(&nodes[i]);
            let mut row_max = 0.0_f64;
            if let Some(r) = row {
                for (target, &raw_val) in r {
                    if let Some(&j) = index_by_id.get(target.as_str())
                        && j != i
                        && raw_val.is_finite()
                        && raw_val > 0.0
                        && raw_val > row_max
                    {
                        row_max = raw_val;
                    }
                }
            }
            let mut row_sum = 0.0_f64;
            if let Some(r) = row
                && row_max > 0.0
            {
                for (target, &raw_val) in r {
                    if let Some(&j) = index_by_id.get(target.as_str())
                        && j != i
                        && raw_val.is_finite()
                        && raw_val > 0.0
                    {
                        let scaled = raw_val / row_max;
                        if scaled.is_finite() && scaled > 0.0 {
                            c_matrix[i][j] += scaled;
                            row_sum += scaled;
                        }
                    }
                }
            }
            if row_sum.is_finite() && row_sum > 0.0 {
                for v in &mut c_matrix[i] {
                    *v /= row_sum;
                }
            } else {
                c_matrix[i].copy_from_slice(&p);
            }
        }

        let alpha = self.params.eigen_trust_damping;
        let one_minus_alpha = 1.0 - alpha;
        let mut t = p.clone();
        let mut next = vec![0.0_f64; n];
        let iters = iterations.max(1);

        for _ in 0..iters {
            for j in 0..n {
                next[j] = alpha * p[j];
            }
            for i in 0..n {
                let ti = t[i];
                if ti == 0.0 {
                    continue;
                }
                let scaled = one_minus_alpha * ti;
                for j in 0..n {
                    if c_matrix[i][j] != 0.0 {
                        next[j] += scaled * c_matrix[i][j];
                    }
                }
            }
            let l1: f64 = next
                .iter()
                .copied()
                .filter(|v| v.is_finite() && *v > 0.0)
                .sum();
            if l1.is_finite() && l1 > 0.0 {
                for j in 0..n {
                    let v = if next[j].is_finite() && next[j] > 0.0 {
                        next[j]
                    } else {
                        0.0
                    };
                    t[j] = v / l1;
                }
            }
        }

        let max_t = t
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v > 0.0)
            .fold(0.0_f64, f64::max);

        let mut result = HashMap::with_capacity(n * 2);
        for (i, id) in nodes.into_iter().enumerate() {
            let norm = if t[i].is_finite() && max_t > 0.0 {
                (t[i] / max_t).clamp(0.0, 1.0)
            } else {
                0.0
            };
            result.insert(id, norm);
        }
        result
    }

    pub fn compute_server_credibility(
        &self,
        eigen_trust_score: f64,
        upheld_appeals: i32,
        total_adjudicated: i32,
        age_days: f64,
        slash_factor: f64,
    ) -> f64 {
        let eigen = if eigen_trust_score.is_finite() {
            eigen_trust_score.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let slash = if slash_factor.is_finite() {
            slash_factor.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let safe_age = if !age_days.is_finite() || age_days < 0.0 {
            0.0
        } else {
            age_days
        };
        let maturity = (safe_age / self.params.maturity_ramp_days).clamp(0.0, 1.0);
        let appeal_survival = if total_adjudicated <= 0 {
            NEUTRAL_APPEAL_PRIOR
        } else {
            self.wilson_lower_bound(upheld_appeals, total_adjudicated)
        };
        let base_quality = (eigen * appeal_survival).sqrt();
        (base_quality * maturity * slash).clamp(0.0, 1.0)
    }

    /// Exact match to Java `HubGovernanceService.computeSmoothedServerCredibility`.
    pub fn compute_smoothed_server_credibility(
        &self,
        eigen_trust_score: f64,
        upheld_appeals: i32,
        total_adjudicated: i32,
        age_days: f64,
        slash_factor: f64,
        slashed: bool,
    ) -> f64 {
        let safe_slash = if slash_factor.is_finite() {
            slash_factor.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if safe_slash <= 0.0 {
            return 0.0;
        }
        let eigen = if eigen_trust_score.is_finite() {
            eigen_trust_score.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if eigen <= 0.0 {
            return 0.0;
        }
        if slashed || safe_slash < 1.0 || total_adjudicated <= 0 {
            return self.compute_server_credibility(
                eigen,
                upheld_appeals,
                total_adjudicated,
                age_days,
                safe_slash,
            );
        }

        let safe_age = if !age_days.is_finite() || age_days < 0.0 {
            0.0
        } else {
            age_days
        };
        let maturity = (safe_age / self.params.maturity_ramp_days).clamp(0.0, 1.0);
        let clamped_upheld = upheld_appeals.clamp(0, total_adjudicated);
        let bayesian_survival = ((clamped_upheld as f64) + COLD_START_PRIOR_UPHELD)
            / ((total_adjudicated as f64) + COLD_START_PRIOR_TOTAL);

        let effective_survival = if total_adjudicated < COLD_START_MIN_ADJUDICATED {
            bayesian_survival
        } else if total_adjudicated < WILSON_FULL_TRANSITION_ADJUDICATED {
            let wilson = self.wilson_lower_bound(clamped_upheld, total_adjudicated);
            let wilson_weight = ((total_adjudicated - (COLD_START_MIN_ADJUDICATED - 1)) as f64)
                / ((WILSON_FULL_TRANSITION_ADJUDICATED - (COLD_START_MIN_ADJUDICATED - 1)) as f64);
            (1.0 - wilson_weight) * bayesian_survival + wilson_weight * wilson
        } else {
            self.wilson_lower_bound(clamped_upheld, total_adjudicated)
        };

        let base_quality = (eigen * effective_survival).sqrt();
        (base_quality * maturity * safe_slash).clamp(0.0, 1.0)
    }

    pub fn check_conflict_of_interest(
        &self,
        reporter_cluster_id: &str,
        target_affiliation_cluster_id: Option<&str>,
        target_is_privileged_on_reporter_server: bool,
    ) -> RecusalDecision {
        let reporter = reporter_cluster_id.trim();
        let target_cluster = target_affiliation_cluster_id.unwrap_or("").trim();
        let same_cluster = !reporter.is_empty() && reporter.eq_ignore_ascii_case(target_cluster);

        if target_is_privileged_on_reporter_server && same_cluster {
            RecusalDecision {
                must_recuse_reporter_cluster: true,
                escalate_to_stewards: true,
                reason: format!(
                    "Target is privileged on reporter's server and affiliated with reporter cluster '{reporter}'; reporter cluster must recuse and escalate to independent stewards."
                ),
            }
        } else if target_is_privileged_on_reporter_server {
            RecusalDecision {
                must_recuse_reporter_cluster: true,
                escalate_to_stewards: true,
                reason: "Target holds privileged/admin status on reporter's server; reporter cluster must recuse and escalate to independent stewards.".to_string(),
            }
        } else if same_cluster {
            RecusalDecision {
                must_recuse_reporter_cluster: true,
                escalate_to_stewards: true,
                reason: format!(
                    "Reporter cluster '{reporter}' matches target's affiliated operator cluster; must recuse and escalate to independent stewards."
                ),
            }
        } else {
            RecusalDecision {
                must_recuse_reporter_cluster: false,
                escalate_to_stewards: false,
                reason: "No conflict of interest detected; standard cross-cluster review applies."
                    .to_string(),
            }
        }
    }

    pub fn evaluate_rogue_owner_circuit_breaker(
        &self,
        overturned_90d: i32,
        adjudicated_90d: i32,
        volume_z_score: f64,
        rejection_rate: f64,
        hash_chain_tampered: bool,
    ) -> CircuitBreakerVerdict {
        if hash_chain_tampered {
            return CircuitBreakerVerdict {
                triggered: true,
                permanent_revoke: true,
                new_slash_factor: 0.0,
                reason: "Audit hash-chain tampering detected; permanent federation key revocation triggered.".to_string(),
            };
        }

        let safe_overturned = overturned_90d.max(0);
        let safe_adjudicated = adjudicated_90d.max(0).max(safe_overturned);
        let safe_z = if volume_z_score.is_finite() {
            volume_z_score
        } else {
            0.0
        };
        let safe_rejection = if rejection_rate.is_finite() {
            rejection_rate.clamp(0.0, 1.0)
        } else {
            0.0
        };

        if safe_adjudicated >= self.params.min_adjudicated_for_breaker {
            let overturn_rate = (safe_overturned as f64) / (safe_adjudicated as f64);
            if overturn_rate > self.params.overturn_rate_threshold {
                let new_slash = (0.40 * (1.0 - overturn_rate)).clamp(0.05, 1.0);
                return CircuitBreakerVerdict {
                    triggered: true,
                    permanent_revoke: false,
                    new_slash_factor: new_slash,
                    reason: format!(
                        "Appeal overturn rate {:.1}% ({safe_overturned}/{safe_adjudicated}) exceeded {:.1}% threshold over >={} cases; server credibility slashed to {new_slash:.2}x.",
                        overturn_rate * 100.0,
                        self.params.overturn_rate_threshold * 100.0,
                        self.params.min_adjudicated_for_breaker
                    ),
                };
            }
        }

        let spam_flood =
            (safe_z >= 3.5 && safe_rejection >= 0.35) || (safe_z >= 2.0 && safe_rejection >= 0.50);
        if spam_flood {
            let new_slash = (0.45 * (1.0 - safe_rejection)).clamp(0.10, 1.0);
            return CircuitBreakerVerdict {
                triggered: true,
                permanent_revoke: false,
                new_slash_factor: new_slash,
                reason: format!(
                    "Anomalous report-volume spike (z={safe_z:.2}) paired with high rejection rate ({:.1}%); server throttled and slashed to {new_slash:.2}x.",
                    safe_rejection * 100.0
                ),
            };
        }

        CircuitBreakerVerdict {
            triggered: false,
            permanent_revoke: false,
            new_slash_factor: 1.0,
            reason: "Server node operating within governance thresholds.".to_string(),
        }
    }
}
