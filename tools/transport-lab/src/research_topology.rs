//! Offline analysis uses the same bounded algorithms as relay admission.
pub use aegis_core::research_topology::*;

use aegis_core::research_topology_analytic::{solve, Ensemble, Solution};
use serde::{Deserialize, Serialize};

/// Keep the established finite-graph schema and the analytical ensemble schema
/// disjoint, even though both are accepted by the offline `topology` action.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum TopologyInput {
    Finite(Request),
    Analytic(AnalyticRequest),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalyticRequest {
    pub schema: AnalyticSchema,
    pub ensemble: Ensemble,
}

#[derive(Debug, Deserialize)]
pub enum AnalyticSchema {
    #[serde(rename = "aegis_cascade_analytic_v1")]
    V1,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum TopologyReport {
    Finite(Box<Analysis>),
    Analytic(Box<AnalyticReport>),
}

#[derive(Debug, Serialize)]
pub struct AnalyticReport {
    pub schema: &'static str,
    pub scope: &'static str,
    pub assumptions: &'static str,
    pub finite_graph_simulated: bool,
    pub internet_reachability_established: bool,
    pub installed_acceptance: bool,
    pub ensemble: Ensemble,
    pub solution: Solution,
}

pub fn analyze_input(input: TopologyInput) -> Result<TopologyReport, ModelError> {
    match input {
        TopologyInput::Finite(request) => Ok(TopologyReport::Finite(Box::new(analyze(request)?))),
        TopologyInput::Analytic(request) => {
            let solution = solve(&request.ensemble)?;
            Ok(TopologyReport::Analytic(Box::new(AnalyticReport {
                schema: "aegis_cascade_analytic_report_v1", scope: "analytic_ensemble_limit",
                assumptions: "N tends to infinity; independent locally tree-like configuration ensembles; independent random dependency bijection; uniform random initial retention; unique giant component; no targeted attacks, clustering or degree/dependency correlations; finite mass normalized only within 1e-12; residual is not a root-error bound",
                finite_graph_simulated: false, internet_reachability_established: false,
                installed_acceptance: false, ensemble: request.ensemble, solution,
            })))
        }
    }
}
