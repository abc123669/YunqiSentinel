use crate::models::{
    EvidenceTier, IncidentCategory, PlayerIdentity, RiskProfile, Severity, WantedLevel,
};
use crate::risk::params::GovernanceParameters;
use std::collections::{HashMap, HashSet};

const SECONDS_PER_DAY: f64 = 86_400.0;
const SECONDS_PER_DAY_I64: i64 = 86_400;
const VELOCITY_WINDOW_SECONDS: i64 = 86_400;
const VELOCITY_HALF_LIFE_HOURS: f64 = 48.0;
const RECIDIVISM_WINDOW_SECONDS: i64 = 180 * SECONDS_PER_DAY_I64;
const DAILY_PLAYTIME_CAP_HOURS: f64 = 2.0;
const MAX_FUTURE_SKEW_SECONDS: i64 = 300;
const MIN_ACTIVE_DECAYED_IMPACT: f64 = 0.5;
const EPS: f64 = 1e-9;

#[derive(Debug, Clone)]
pub struct AdjudicatedIncident {
    pub incident_id: String,
    pub server_key_id: String,
    pub operator_cluster_id: String,
    pub category: IncidentCategory,
    pub severity: Severity,
    pub evidence_tier: EvidenceTier,
    pub server_credibility_at_time: f64,
    pub occurred_at_epoch_sec: i64,
    pub local_only: bool,
    pub overturned: bool,
    pub verified_reviewer_count: i32,
    pub emergency_council_approved: bool,
}

impl AdjudicatedIncident {
    pub fn normalized(mut self) -> Self {
        self.server_key_id = self.server_key_id.trim().to_string();
        if self.operator_cluster_id.trim().is_empty() {
            self.operator_cluster_id = self.server_key_id.clone();
        } else {
            self.operator_cluster_id = self.operator_cluster_id.trim().to_string();
        }
        if !self.server_credibility_at_time.is_finite() {
            self.server_credibility_at_time = 0.0;
        } else {
            self.server_credibility_at_time = self.server_credibility_at_time.clamp(0.0, 1.0);
        }
        self.verified_reviewer_count = self.verified_reviewer_count.max(0);
        self
    }
}

#[derive(Debug, Clone)]
pub struct CleanPlaytimeRecord {
    pub epoch_day: i64,
    pub hours_played: f64,
    pub server_credibility: f64,
}

#[derive(Debug, Clone, Default)]
pub struct RiskScoringEngine {
    params: GovernanceParameters,
}

impl RiskScoringEngine {
    pub fn new(params: GovernanceParameters) -> Self {
        Self { params }
    }

    pub fn evaluate(
        &self,
        id: PlayerIdentity,
        incidents: &[AdjudicatedIncident],
        playtime: &[CleanPlaytimeRecord],
        evasion_risk: f64,
        now_epoch_sec: i64,
    ) -> RiskProfile {
        let clamped_evasion = if evasion_risk.is_finite() {
            evasion_risk.clamp(0.0, 100.0)
        } else {
            0.0
        };

        let mut explanations = Vec::new();
        let federatable = id.is_federatable();

        let mut overturned_count = 0usize;
        let mut ignored_e0_count = 0usize;
        let mut ignored_future_count = 0usize;
        let mut fed_incidents: Vec<&AdjudicatedIncident> = Vec::new();
        let mut local_incidents: Vec<&AdjudicatedIncident> = Vec::new();

        for inc in incidents {
            if inc.overturned {
                overturned_count += 1;
                continue;
            }
            if is_future_dated(inc.occurred_at_epoch_sec, now_epoch_sec) {
                ignored_future_count += 1;
                continue;
            }
            if inc.evidence_tier == EvidenceTier::E0Assertion {
                ignored_e0_count += 1;
            } else if inc.local_only {
                local_incidents.push(inc);
            } else if federatable {
                fed_incidents.push(inc);
            }
        }

        if !federatable {
            explanations.push(format!(
                "Identity namespace {} is non-federatable; federatedRisk and velocityRisk are forced to 0.0 (local scoring only).",
                id.namespace.as_str()
            ));
        }
        if overturned_count > 0 {
            explanations.push(format!(
                "Excluded {overturned_count} overturned incident(s) (0.0 impact)."
            ));
        }
        if ignored_future_count > 0 {
            explanations.push(format!(
                "Excluded {ignored_future_count} future-dated incident(s) (> {MAX_FUTURE_SKEW_SECONDS}s ahead of evaluation clock)."
            ));
        }
        if ignored_e0_count > 0 {
            explanations.push(format!(
                "Excluded {ignored_e0_count} E0 assertion-only report(s) (0.0 impact)."
            ));
        }

        // 1. Federated Risk
        let mut federated_risk = 0.0;
        let mut corroborating_clusters = 0i32;
        let mut decayed_excluded_count = 0usize;
        let mut active_fed_incidents: Vec<&AdjudicatedIncident> = Vec::new();

        if federatable && !fed_incidents.is_empty() {
            let fed_recidivism_prior =
                count_distinct_cluster_days_in_180d(&fed_incidents, now_epoch_sec, false);
            let fed_rho = self.compute_recidivism_multiplier(fed_recidivism_prior);

            let mut cluster_raw_impact: HashMap<String, f64> = HashMap::new();
            let mut active_fed_clusters: HashSet<String> = HashSet::new();

            for &inc in &fed_incidents {
                let impact = self.compute_decayed_impact(inc, fed_rho, now_epoch_sec, false);
                let cluster = normalize_cluster_id(&inc.operator_cluster_id);
                if impact >= MIN_ACTIVE_DECAYED_IMPACT {
                    active_fed_incidents.push(inc);
                    active_fed_clusters.insert(cluster.clone());
                } else if inc.server_credibility_at_time > 0.0 {
                    decayed_excluded_count += 1;
                }
                if impact > 0.0 {
                    *cluster_raw_impact.entry(cluster).or_insert(0.0) += impact;
                }
            }

            let mut total_capped_mass = 0.0;
            let mut capped_cluster_count = 0usize;
            for raw in cluster_raw_impact.values() {
                let capped = raw.min(self.params.cluster_cap);
                if *raw > self.params.cluster_cap + EPS {
                    capped_cluster_count += 1;
                }
                total_capped_mass += capped;
            }
            corroborating_clusters = active_fed_clusters.len() as i32;
            federated_risk = self.saturation_score(total_capped_mass);

            if fed_rho > 1.0 + EPS {
                explanations.push(format!(
                    "Federated recidivism multiplier {fed_rho:.2}x applied ({fed_recidivism_prior} prior active cluster-day(s) in 180d)."
                ));
            }
            if capped_cluster_count > 0 {
                explanations.push(format!(
                    "Per-operator-cluster cap (M_cap={:.1}) clamped {capped_cluster_count} cluster(s); R_fed={federated_risk:.2} across {corroborating_clusters} corroborating cluster(s).",
                    self.params.cluster_cap
                ));
            } else if corroborating_clusters > 0 {
                explanations.push(format!(
                    "Federated risk R_fed={federated_risk:.2} from {corroborating_clusters} corroborating cluster(s)."
                ));
            }
        }

        // 2. Local Risk
        let mut local_risk = 0.0;
        let mut active_local_incidents: Vec<&AdjudicatedIncident> = Vec::new();
        if !local_incidents.is_empty() {
            let local_recidivism_prior =
                count_distinct_cluster_days_in_180d(&local_incidents, now_epoch_sec, true);
            let local_rho = self.compute_recidivism_multiplier(local_recidivism_prior);
            let mut local_mass = 0.0;
            for &inc in &local_incidents {
                let impact = self.compute_decayed_impact(inc, local_rho, now_epoch_sec, true);
                if impact >= MIN_ACTIVE_DECAYED_IMPACT {
                    active_local_incidents.push(inc);
                } else if inc.server_credibility_at_time > 0.0 {
                    decayed_excluded_count += 1;
                }
                local_mass += impact;
            }
            local_risk = self.saturation_score(local_mass);
            if !active_local_incidents.is_empty() {
                explanations.push(format!(
                    "Local risk R_local={local_risk:.2} from {} active local incident(s).",
                    active_local_incidents.len()
                ));
            }
        }
        if decayed_excluded_count > 0 {
            explanations.push(format!(
                "Excluded {decayed_excluded_count} ancient decayed incident(s) (decayed impact < 0.5) from active wanted-level gates."
            ));
        }

        // 3. Cross-Cluster Velocity Risk
        let velocity_risk = if federatable {
            compute_velocity_risk(&active_fed_incidents, now_epoch_sec)
        } else {
            0.0
        };
        if velocity_risk > 0.0 {
            explanations.push(format!(
                "Cross-cluster burst velocity R_vel={velocity_risk:.2} (24h multi-cluster spike with 48h half-life decay)."
            ));
        }
        if clamped_evasion > 0.0 {
            explanations.push(format!(
                "Ban evasion channel input R_evasion={clamped_evasion:.2}."
            ));
        }

        // 4. Composite Dynamic Risk
        let dynamic_risk = self.compute_composite_dynamic_risk(
            federatable,
            federated_risk,
            local_risk,
            clamped_evasion,
            velocity_risk,
        );

        // 5. Hard-Gated Wanted Level
        let wanted_level = determine_wanted_level(
            federatable,
            dynamic_risk,
            &active_fed_incidents,
            &active_local_incidents,
            &mut explanations,
        );

        // 6. Clean-Playtime Recovery & Decoupled Trust Score
        let has_recent_blocking = self.has_unresolved_l2_plus_in_clean_gate(
            federatable,
            &fed_incidents,
            &local_incidents,
            wanted_level,
            now_epoch_sec,
        );
        let effective_playtime_hours = compute_effective_playtime_hours(playtime, now_epoch_sec);
        let mut recovery_bonus = 0.0;
        if has_recent_blocking {
            explanations.push(format!(
                "Playtime trust recovery gated to 0.0: unresolved L2+ incident within past {} days.",
                self.params.clean_gate_days
            ));
        } else if effective_playtime_hours > 0.0 {
            recovery_bonus = self.params.recovery_max
                * (effective_playtime_hours
                    / (effective_playtime_hours + self.params.recovery_half_sat_hours));
            explanations.push(format!(
                "Clean playtime recovery +{recovery_bonus:.2} trust (H_eff={effective_playtime_hours:.2}h, 2.0h/day cap, {}d clean gate satisfied).",
                self.params.clean_gate_days
            ));
        }

        let trust_penalty = if federatable {
            federated_risk.max(local_risk)
        } else {
            local_risk
        };
        let trust_score = (self.params.trust_baseline + recovery_bonus - trust_penalty).clamp(0.0, 100.0);

        let active_strike_count = (if federatable {
            active_fed_incidents.len()
        } else {
            0
        } + active_local_incidents.len()) as i32;

        explanations.push(format!(
            "Final profile: Wanted={}, DynamicRisk={dynamic_risk:.2}, Trust={trust_score:.2} (activeStrikes={active_strike_count}, clusters={corroborating_clusters}).",
            wanted_level.as_str()
        ));

        RiskProfile {
            identity: id,
            trust_score: round2(trust_score),
            dynamic_risk: round2(dynamic_risk),
            federated_risk: round2(federated_risk),
            local_risk: round2(local_risk),
            evasion_risk: round2(clamped_evasion),
            velocity_risk: round2(velocity_risk),
            wanted_level,
            active_strike_count,
            corroborating_clusters,
            evaluated_at_epoch_sec: now_epoch_sec,
            explanations,
        }
    }

    pub fn compute_recidivism_multiplier(&self, prior_incidents_in_180d: i32) -> f64 {
        let clamped = prior_incidents_in_180d.clamp(0, self.params.recidivism_max_count);
        (1.0 + self.params.recidivism_step * (clamped as f64)).min(self.params.recidivism_cap)
    }

    pub fn compute_decayed_impact(
        &self,
        incident: &AdjudicatedIncident,
        recidivism_multiplier: f64,
        now_epoch_sec: i64,
        local_mode: bool,
    ) -> f64 {
        if incident.overturned || is_future_dated(incident.occurred_at_epoch_sec, now_epoch_sec) {
            return 0.0;
        }
        if (!local_mode && incident.local_only) || incident.evidence_tier == EvidenceTier::E0Assertion {
            return 0.0;
        }
        let evidence_weight = incident.evidence_tier.weight_multiplier();
        let credibility = incident.server_credibility_at_time;
        if evidence_weight <= 0.0 || credibility <= 0.0 {
            return 0.0;
        }
        let delta_days = if now_epoch_sec <= incident.occurred_at_epoch_sec {
            0.0
        } else {
            ((now_epoch_sec - incident.occurred_at_epoch_sec) as f64) / SECONDS_PER_DAY
        };
        let decay = 2.0_f64.powf(-delta_days / incident.severity.half_life_days());
        let rho = recidivism_multiplier.max(1.0);
        incident.severity.base_weight() * evidence_weight * credibility * rho * decay
    }

    fn compute_composite_dynamic_risk(
        &self,
        federatable: bool,
        federated_risk: f64,
        local_risk: f64,
        evasion_risk: f64,
        velocity_risk: f64,
    ) -> f64 {
        let linear = self.params.w_fed * federated_risk
            + self.params.w_local * local_risk
            + self.params.w_evasion * evasion_risk
            + self.params.w_vel * velocity_risk;

        let local_scale = if self.params.w_local <= 0.0 {
            0.0
        } else {
            (self.params.w_local / GovernanceParameters::DEFAULT_W_LOCAL).min(1.0)
        };
        let local_base = local_risk * local_scale;

        if !federatable {
            let local_boosted =
                local_base + (100.0 - local_base) * ((self.params.w_evasion * evasion_risk) / 100.0);
            return linear.max(local_boosted).clamp(0.0, 100.0);
        }

        let fed_scale = if self.params.w_fed <= 0.0 {
            0.0
        } else {
            (self.params.w_fed / GovernanceParameters::DEFAULT_W_FED).min(1.0)
        };
        let fed_base = federated_risk * fed_scale;
        let fed_boosted = fed_base
            + (100.0 - fed_base)
                * ((self.params.w_local * local_risk
                    + self.params.w_evasion * evasion_risk
                    + self.params.w_vel * velocity_risk)
                    / 100.0);
        let local_boosted = local_base
            + (100.0 - local_base)
                * ((self.params.w_evasion * evasion_risk + self.params.w_vel * velocity_risk)
                    / 100.0);

        linear.max(fed_boosted.max(local_boosted)).clamp(0.0, 100.0)
    }

    fn has_unresolved_l2_plus_in_clean_gate(
        &self,
        federatable: bool,
        fed_incidents: &[&AdjudicatedIncident],
        local_incidents: &[&AdjudicatedIncident],
        wanted_level: WantedLevel,
        now_epoch_sec: i64,
    ) -> bool {
        let gate_window = self.params.clean_gate_days * SECONDS_PER_DAY_I64;
        if gate_window <= 0 {
            return false;
        }
        if federatable
            && has_blocking_incident_in_window(
                fed_incidents,
                wanted_level,
                now_epoch_sec,
                gate_window,
            )
        {
            return true;
        }
        has_blocking_incident_in_window(local_incidents, wanted_level, now_epoch_sec, gate_window)
    }

    fn saturation_score(&self, mass: f64) -> f64 {
        if mass <= 0.0 {
            return 0.0;
        }
        (100.0 * (1.0 - (-mass / self.params.fed_tau).exp())).clamp(0.0, 100.0)
    }
}

fn compute_effective_playtime_hours(playtime: &[CleanPlaytimeRecord], now_epoch_sec: i64) -> f64 {
    if playtime.is_empty() {
        return 0.0;
    }
    let now_epoch_day = now_epoch_sec.div_euclid(SECONDS_PER_DAY_I64);
    let mut by_day: HashMap<i64, Vec<&CleanPlaytimeRecord>> = HashMap::new();
    for rec in playtime {
        if rec.hours_played <= 0.0 || rec.server_credibility <= 0.0 || rec.epoch_day > now_epoch_day
        {
            continue;
        }
        by_day.entry(rec.epoch_day).or_default().push(rec);
    }
    let mut total = 0.0;
    for mut records in by_day.into_values() {
        records.sort_by(|a, b| {
            b.server_credibility
                .partial_cmp(&a.server_credibility)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mut remaining = DAILY_PLAYTIME_CAP_HOURS;
        for rec in records {
            if remaining <= 0.0 {
                break;
            }
            let counted = remaining.min(rec.hours_played);
            total += counted * rec.server_credibility;
            remaining -= counted;
        }
    }
    total
}

fn compute_velocity_risk(fed_incidents: &[&AdjudicatedIncident], now_epoch_sec: i64) -> f64 {
    let credible: Vec<&AdjudicatedIncident> = fed_incidents
        .iter()
        .copied()
        .filter(|i| i.server_credibility_at_time > 0.0)
        .collect();
    if credible.len() < 2 {
        return 0.0;
    }
    let mut max_velocity = 0.0_f64;
    for anchor in &credible {
        let window_end = anchor.occurred_at_epoch_sec;
        let window_start = window_end.saturating_sub(VELOCITY_WINDOW_SECONDS);
        let mut clusters: HashSet<String> = HashSet::new();
        for cand in &credible {
            let ts = cand.occurred_at_epoch_sec;
            if ts >= window_start && ts <= window_end {
                clusters.insert(normalize_cluster_id(&cand.operator_cluster_id));
            }
        }
        let distinct = clusters.len();
        if distinct >= 2 {
            let base_vel = (((distinct - 1) as f64) * 35.0).min(100.0);
            let age_hours = if now_epoch_sec <= window_end {
                0.0
            } else {
                ((now_epoch_sec - window_end) as f64) / 3600.0
            };
            let decayed = base_vel * 2.0_f64.powf(-age_hours / VELOCITY_HALF_LIFE_HOURS);
            if decayed > max_velocity {
                max_velocity = decayed;
            }
        }
    }
    max_velocity.clamp(0.0, 100.0)
}

fn determine_wanted_level(
    federatable: bool,
    dynamic_risk: f64,
    fed_incidents: &[&AdjudicatedIncident],
    local_incidents: &[&AdjudicatedIncident],
    explanations: &mut Vec<String>,
) -> WantedLevel {
    if federatable {
        let mut e2_cluster_max_cred: HashMap<String, f64> = HashMap::new();
        let mut e2_cluster_max_reviewers: HashMap<String, i32> = HashMap::new();
        let mut e1_cluster_max_cred: HashMap<String, f64> = HashMap::new();
        let mut has_critical_exploit_or_raid_e3 = false;
        let mut has_emergency_council_approved = false;
        let mut has_peer_reviewed_e2 = false;

        for &inc in fed_incidents {
            if inc.server_credibility_at_time <= 0.0 {
                continue;
            }
            let cluster = normalize_cluster_id(&inc.operator_cluster_id);
            if inc.evidence_tier.is_at_least(EvidenceTier::E1Telemetry) {
                e1_cluster_max_cred
                    .entry(cluster.clone())
                    .and_modify(|v| *v = v.max(inc.server_credibility_at_time))
                    .or_insert(inc.server_credibility_at_time);
            }
            let is_verified_e2_plus = inc.evidence_tier.is_at_least(EvidenceTier::E2PeerVerified)
                && inc.verified_reviewer_count >= 1;
            if is_verified_e2_plus {
                e2_cluster_max_cred
                    .entry(cluster.clone())
                    .and_modify(|v| *v = v.max(inc.server_credibility_at_time))
                    .or_insert(inc.server_credibility_at_time);
                e2_cluster_max_reviewers
                    .entry(cluster)
                    .and_modify(|v| *v = (*v).max(inc.verified_reviewer_count))
                    .or_insert(inc.verified_reviewer_count);
                if inc.verified_reviewer_count >= 2 {
                    has_peer_reviewed_e2 = true;
                }
            }
            if inc.emergency_council_approved {
                has_emergency_council_approved = true;
            }
            if inc.severity == Severity::Critical
                && matches!(
                    inc.category,
                    IncidentCategory::ExploitCrash | IncidentCategory::HarassmentRaid
                )
                && inc.evidence_tier == EvidenceTier::E3Corroborated
                && inc.verified_reviewer_count >= 1
            {
                has_critical_exploit_or_raid_e3 = true;
            }
        }

        let distinct_e2_clusters = e2_cluster_max_cred.len();
        let sum_e2_cred: f64 = e2_cluster_max_cred.values().sum();
        let distinct_reviewers = e2_cluster_max_reviewers
            .values()
            .copied()
            .max()
            .unwrap_or(0);

        if (dynamic_risk >= 90.0 - EPS || has_critical_exploit_or_raid_e3)
            && (distinct_e2_clusters >= 3 || has_emergency_council_approved)
        {
            let detail = if has_emergency_council_approved {
                "emergency council approval".to_string()
            } else {
                format!("{distinct_e2_clusters} distinct E2+ clusters")
            };
            explanations.push(format!(
                "Wanted L5 gate met: critical threat corroborated by {detail}."
            ));
            return WantedLevel::L5CriticalThreat;
        }

        if dynamic_risk >= 75.0 - EPS
            && distinct_e2_clusters >= 2
            && sum_e2_cred >= 1.4 - EPS
            && distinct_reviewers >= 3
        {
            explanations.push(format!(
                "Wanted L4 gate met: R={dynamic_risk:.2} >= 75, {distinct_e2_clusters} E2+ clusters (sum c_k={sum_e2_cred:.2} >= 1.4), >={distinct_reviewers} distinct independent reviewers."
            ));
            return WantedLevel::L4Wanted;
        }

        let mut qualified_e1_clusters = 0usize;
        let mut sum_qualified_e1_cred = 0.0;
        for &ck in e1_cluster_max_cred.values() {
            if ck >= 0.50 - EPS {
                qualified_e1_clusters += 1;
                sum_qualified_e1_cred += ck;
            }
        }
        let l3_multi_cluster = qualified_e1_clusters >= 2 && sum_qualified_e1_cred >= 1.1 - EPS;
        if dynamic_risk >= 60.0 - EPS && (l3_multi_cluster || has_peer_reviewed_e2) {
            if l3_multi_cluster {
                explanations.push(format!(
                    "Wanted L3 gate met: R={dynamic_risk:.2} >= 60 across {qualified_e1_clusters} E1+ clusters (sum c_k={sum_qualified_e1_cred:.2} >= 1.1)."
                ));
            } else {
                explanations.push(format!(
                    "Wanted L3 gate met: R={dynamic_risk:.2} >= 60 with peer-verified E2+ bundle (>= 2 independent reviewers)."
                ));
            }
            return WantedLevel::L3Watchlist;
        }

        if dynamic_risk >= 60.0 - EPS {
            explanations.push("Wanted level hard-capped at <= L2: multi-cluster corroboration or >=2 independent E2 reviewers required for L3+.".to_string());
        }
    }

    let has_qualified_e1_l2 =
        has_qualified_bundle(federatable, fed_incidents, local_incidents, 0.45 - EPS);
    if dynamic_risk >= 40.0 - EPS && has_qualified_e1_l2 {
        explanations.push(format!(
            "Wanted L2 gate met: R={dynamic_risk:.2} >= 40 with E1+ evidence (c_s >= 0.45)."
        ));
        return WantedLevel::L2Caution;
    }

    let has_any_e1 = has_qualified_bundle(federatable, fed_incidents, local_incidents, 0.0);
    if dynamic_risk >= 20.0 - EPS || has_any_e1 {
        explanations.push(format!(
            "Wanted L1 advisory: R={dynamic_risk:.2}{}.",
            if has_any_e1 {
                " with >=1 E1+ bundle"
            } else {
                ""
            }
        ));
        return WantedLevel::L1Advisory;
    }

    WantedLevel::L0Clean
}

fn has_qualified_bundle(
    federatable: bool,
    fed_incidents: &[&AdjudicatedIncident],
    local_incidents: &[&AdjudicatedIncident],
    min_cred: f64,
) -> bool {
    if federatable {
        for &inc in fed_incidents {
            if inc.evidence_tier.is_at_least(EvidenceTier::E1Telemetry)
                && inc.server_credibility_at_time >= min_cred
                && inc.server_credibility_at_time > 0.0
            {
                return true;
            }
        }
    }
    for &inc in local_incidents {
        if inc.evidence_tier.is_at_least(EvidenceTier::E1Telemetry)
            && inc.server_credibility_at_time >= min_cred
            && inc.server_credibility_at_time > 0.0
        {
            return true;
        }
    }
    false
}

fn has_blocking_incident_in_window(
    incidents: &[&AdjudicatedIncident],
    wanted_level: WantedLevel,
    now_epoch_sec: i64,
    gate_window: i64,
) -> bool {
    let min_epoch = now_epoch_sec.saturating_sub(gate_window);
    for &inc in incidents {
        if inc.overturned || inc.server_credibility_at_time <= 0.0 {
            continue;
        }
        if is_future_dated(inc.occurred_at_epoch_sec, now_epoch_sec)
            || inc.occurred_at_epoch_sec < min_epoch
        {
            continue;
        }
        if !inc.evidence_tier.is_at_least(EvidenceTier::E1Telemetry) {
            continue;
        }
        if inc.severity.rank() >= Severity::Moderate.rank()
            || wanted_level.is_at_least(WantedLevel::L2Caution)
        {
            return true;
        }
    }
    false
}

fn count_distinct_cluster_days_in_180d(
    incidents: &[&AdjudicatedIncident],
    now_epoch_sec: i64,
    local_mode: bool,
) -> i32 {
    let min_epoch = now_epoch_sec.saturating_sub(RECIDIVISM_WINDOW_SECONDS);
    let mut cluster_days: HashSet<String> = HashSet::new();
    for &inc in incidents {
        if inc.server_credibility_at_time <= 0.0 {
            continue;
        }
        if !is_future_dated(inc.occurred_at_epoch_sec, now_epoch_sec)
            && inc.occurred_at_epoch_sec >= min_epoch
        {
            let epoch_day = inc.occurred_at_epoch_sec.div_euclid(SECONDS_PER_DAY_I64);
            let scope = if local_mode {
                normalize_cluster_id(&inc.server_key_id)
            } else {
                normalize_cluster_id(&inc.operator_cluster_id)
            };
            cluster_days.insert(format!("{scope}:{epoch_day}"));
        }
    }
    (cluster_days.len() as i32 - 1).max(0)
}

fn normalize_cluster_id(cluster_id: &str) -> String {
    cluster_id.trim().to_ascii_lowercase()
}

fn is_future_dated(occurred_at_epoch_sec: i64, now_epoch_sec: i64) -> bool {
    if now_epoch_sec > i64::MAX - MAX_FUTURE_SKEW_SECONDS {
        return false;
    }
    occurred_at_epoch_sec > now_epoch_sec + MAX_FUTURE_SKEW_SECONDS
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::IdentityNamespace;

    #[test]
    fn local_assertions_cannot_score_or_block_recovery() {
        let engine = RiskScoringEngine::default();
        let id = PlayerIdentity {
            namespace: IdentityNamespace::OfflineLocal,
            uuid: "id".into(),
            username: "player".into(),
            local_server_id: "srv".into(),
        };
        let mut incident = AdjudicatedIncident {
            incident_id: "claim".into(),
            server_key_id: "srv".into(),
            operator_cluster_id: "cluster".into(),
            category: IncidentCategory::TntAbuse,
            severity: Severity::Critical,
            evidence_tier: EvidenceTier::E0Assertion,
            server_credibility_at_time: 1.0,
            occurred_at_epoch_sec: 864000,
            local_only: true,
            overturned: false,
            verified_reviewer_count: 2,
            emergency_council_approved: true,
        };
        let play = [CleanPlaytimeRecord {
            epoch_day: 9,
            hours_played: 2.0,
            server_credibility: 1.0,
        }];
        let clean = engine.evaluate(id.clone(), &[], &play, 0.0, 864000);
        let actual = engine.evaluate(id.clone(), &[incident.clone()], &play, 0.0, 864000);
        assert_eq!(engine.compute_decayed_impact(&incident, 1.0, 864000, true), 0.0);
        assert_eq!(actual.dynamic_risk, 0.0);
        assert_eq!(actual.active_strike_count, 0);
        assert_eq!(actual.trust_score, clean.trust_score);
        assert_eq!(actual.wanted_level, WantedLevel::L0Clean);
        incident.evidence_tier = EvidenceTier::E2PeerVerified;
        assert!(engine.evaluate(id, &[incident], &play, 0.0, 864000).local_risk > 0.0);
    }
}
