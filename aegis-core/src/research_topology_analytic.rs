//! Offline Buldyrev et al., arXiv:0907.1182v1, §III eq. (9)–(14).
//!
//! Two independent, locally tree-like configuration-model ensembles, a random
//! dependency bijection, uniform initial retention p and N → infinity. This is
//! neither finite-graph pruning nor a reachability/admission heuristic.
//!
//! For retention q, f = G1(1-q(1-f)) and p_layer(q) = 1-G0(1-q(1-f)).
//! f is the least branching root (iteration from zero). The mutual equations
//! x=p*p_A(y), y=p*p_B(x) select the greatest root by descending from (p,p).
//! At convergence S=p*p_A(y)*p_B(x), a fraction of the ORIGINAL population.
//! Residual tolerances are not certified root-error bounds near tangencies.
use crate::research_topology::ModelError;
use serde::{Deserialize, Serialize};

pub const MAX_DEGREE: usize = 128;
/// At most this many G1 evaluations, before the bounded degree sum cost.
pub const MAX_GENERATING_EVALUATIONS: usize = 2_000_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DegreeDistribution {
    /// Exact Poisson generating function, not a truncated sampled histogram.
    Poisson { mean: f64 },
    /// P(k), k=0..=128. Sum must be one within 1e-12; only that roundoff
    /// discrepancy is normalized. An all-isolated ensemble is supported.
    Finite { probabilities: Vec<f64> },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolverConfig {
    pub tolerance: f64,
    pub inner_iteration_cap: usize,
    pub outer_iteration_cap: usize,
}
impl SolverConfig {
    fn validate(&self) -> Result<(), ModelError> {
        if !self.tolerance.is_finite() || !(1e-14..=1e-6).contains(&self.tolerance)
            || !(1..=8192).contains(&self.inner_iteration_cap)
            || !(1..=2048).contains(&self.outer_iteration_cap)
            // Each outer round solves three layer equations, each with one
            // final residual evaluation. No unchecked product or hidden retry.
            || 3 * (self.inner_iteration_cap + 1) * self.outer_iteration_cap > MAX_GENERATING_EVALUATIONS
        {
            return Err(ModelError("analytic tolerance/iteration/work budget"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ensemble {
    pub a: DegreeDistribution,
    pub b: DegreeDistribution,
    pub retained: f64,
    pub solver: SolverConfig,
}

#[derive(Clone, Debug, Serialize)]
pub struct LayerSolution {
    pub retention: f64,
    pub f: f64,
    pub z: f64,
    /// Eq. (9)/(12), relative to retained nodes, not the original population.
    pub giant_fraction_of_retained: f64,
    pub residual_eq10: f64,
    pub iterations: usize,
    pub converged: bool,
    pub root_selection: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Solution {
    pub x: f64,
    pub y: f64,
    /// None if ANY inner solve or the outer solve exhausted its cap.
    pub mutual_fraction_of_original: Option<f64>,
    pub layer_a: LayerSolution,
    pub layer_b: LayerSolution,
    /// Explicit extra solve at p*p_B(x), needed to check eq. (14).
    pub composed_layer_a: LayerSolution,
    pub residual_eq13_a: f64,
    pub residual_eq13_b: f64,
    pub residual_eq14: f64,
    pub iterations: usize,
    pub converged: bool,
    pub stop_reason: &'static str,
    pub root_selection: &'static str,
    pub solver: SolverConfig,
}

struct Checked<'a> {
    distribution: &'a DegreeDistribution,
    total: f64,
    mean_raw: f64,
    excess_mean: f64,
}
impl<'a> Checked<'a> {
    fn new(distribution: &'a DegreeDistribution) -> Result<Self, ModelError> {
        match distribution {
            DegreeDistribution::Poisson { mean } => {
                if !mean.is_finite() || *mean <= 0.0 || *mean > MAX_DEGREE as f64 {
                    return Err(ModelError("analytic Poisson mean"));
                }
                Ok(Self {
                    distribution,
                    total: 1.0,
                    mean_raw: *mean,
                    excess_mean: *mean,
                })
            }
            DegreeDistribution::Finite { probabilities: ps } => {
                if ps.is_empty()
                    || ps.len() > MAX_DEGREE + 1
                    || ps
                        .iter()
                        .any(|p| !p.is_finite() || !(0.0..=1.0).contains(p))
                {
                    return Err(ModelError("analytic degree distribution bounds"));
                }
                let total: f64 = ps.iter().sum();
                if (total - 1.0).abs() > 1e-12 {
                    return Err(ModelError("analytic probability mass"));
                }
                let mean_raw: f64 = ps.iter().enumerate().map(|(k, p)| k as f64 * p).sum();
                // Only isolated vertices and cycles have G1(z)=z: no unique
                // extensive giant and no unambiguous critical branching root.
                if mean_raw > 0.0
                    && ps
                        .iter()
                        .enumerate()
                        .all(|(k, p)| k == 0 || k == 2 || *p == 0.0)
                {
                    return Err(ModelError("analytic degenerate cycle ensemble unsupported"));
                }
                let factorial: f64 = ps
                    .iter()
                    .enumerate()
                    .map(|(k, p)| (k * k.saturating_sub(1)) as f64 * p)
                    .sum();
                Ok(Self {
                    distribution,
                    total,
                    mean_raw,
                    excess_mean: if mean_raw == 0.0 {
                        0.0
                    } else {
                        factorial / mean_raw
                    },
                })
            }
        }
    }
    fn g1(&self, z: f64) -> f64 {
        match self.distribution {
            DegreeDistribution::Poisson { mean } => (mean * (z - 1.0)).exp(),
            DegreeDistribution::Finite { probabilities } => {
                if self.mean_raw == 0.0 {
                    return 1.0;
                }
                (probabilities
                    .iter()
                    .enumerate()
                    .skip(1)
                    .map(|(k, p)| k as f64 * p * z.powi(k as i32 - 1))
                    .sum::<f64>()
                    / self.mean_raw)
                    .clamp(0.0, 1.0)
            }
        }
    }
    fn giant(&self, removed_edge_probability: f64) -> f64 {
        match self.distribution {
            DegreeDistribution::Poisson { mean } => -(-mean * removed_edge_probability).exp_m1(),
            DegreeDistribution::Finite { probabilities } => {
                // log1p/expm1 avoid cancellation near f=1. k=0 is explicitly
                // omitted, including at z=0 where 0*log(0) would be NaN.
                let log_z = (-removed_edge_probability).ln_1p();
                (probabilities
                    .iter()
                    .enumerate()
                    .skip(1)
                    .map(|(k, p)| p * -(k as f64 * log_z).exp_m1())
                    .sum::<f64>()
                    / self.total)
                    .clamp(0.0, 1.0)
            }
        }
    }
    fn layer(&self, q: f64, c: &SolverConfig) -> LayerSolution {
        let mut f = 0.0;
        let mut iterations = 0;
        if q * self.excess_mean <= 1.0 {
            // Subcritical/critical branching, excluding degenerate cycle cases
            // at validation. Avoid slow iteration toward the known f=1 root.
            f = 1.0;
        } else {
            for i in 1..=c.inner_iteration_cap {
                let next = self.g1(1.0 - q * (1.0 - f));
                iterations = i;
                let delta = (next - f).abs();
                f = next;
                if delta <= c.tolerance {
                    break;
                }
            }
        }
        let edge_loss = q * (1.0 - f);
        let z = 1.0 - edge_loss;
        let residual = (f - self.g1(z)).abs();
        LayerSolution {
            retention: q,
            f,
            z,
            giant_fraction_of_retained: self.giant(edge_loss),
            residual_eq10: residual,
            iterations,
            converged: residual <= c.tolerance,
            root_selection: "least_branching_root_from_zero",
        }
    }
}

fn retention(q: f64) -> Result<(), ModelError> {
    if !q.is_finite() || !(0.0..=1.0).contains(&q) {
        return Err(ModelError("analytic retention"));
    }
    Ok(())
}

/// Single-layer eq. (9)–(12), useful for independent reference/residual checks.
pub fn single_layer(
    distribution: &DegreeDistribution,
    q: f64,
    solver: &SolverConfig,
) -> Result<LayerSolution, ModelError> {
    solver.validate()?;
    retention(q)?;
    Ok(Checked::new(distribution)?.layer(q, solver))
}

pub fn solve(ensemble: &Ensemble) -> Result<Solution, ModelError> {
    let c = ensemble.solver;
    c.validate()?;
    let p = ensemble.retained;
    retention(p)?;
    let a = Checked::new(&ensemble.a)?;
    let b = Checked::new(&ensemble.b)?;
    let (mut x, mut y) = (p, p);
    for iterations in 1..=c.outer_iteration_cap {
        let layer_a = a.layer(y, &c);
        let layer_b = b.layer(x, &c);
        let next_x = p * layer_a.giant_fraction_of_retained;
        let next_y = p * layer_b.giant_fraction_of_retained;
        let composed_layer_a = a.layer(next_y, &c);
        let residual_eq13_a = (x - next_x).abs();
        let residual_eq13_b = (y - next_y).abs();
        let residual_eq14 = (x - p * composed_layer_a.giant_fraction_of_retained).abs();
        let inner_converged = layer_a.converged && layer_b.converged && composed_layer_a.converged;
        let converged = inner_converged
            && residual_eq13_a <= c.tolerance
            && residual_eq13_b <= c.tolerance
            && residual_eq14 <= c.tolerance;
        if converged || !inner_converged || iterations == c.outer_iteration_cap {
            return Ok(Solution {
                x,
                y,
                mutual_fraction_of_original: converged.then_some(
                    p * layer_a.giant_fraction_of_retained * layer_b.giant_fraction_of_retained,
                ),
                layer_a,
                layer_b,
                composed_layer_a,
                residual_eq13_a,
                residual_eq13_b,
                residual_eq14,
                iterations,
                converged,
                stop_reason: if converged {
                    "residual_tolerance"
                } else if !inner_converged {
                    "inner_iteration_cap"
                } else {
                    "outer_iteration_cap"
                },
                root_selection: "greatest_mutual_root_descending_from_p",
                solver: c,
            });
        }
        x = next_x;
        y = next_y;
    }
    unreachable!("validated nonzero outer iteration cap")
}
