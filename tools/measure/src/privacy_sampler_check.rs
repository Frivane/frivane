//! Independent finite-grid CDF and MI/cost checker. No optimizer calls and no
//! sampling estimates; this checks an inner-record law, never a wire guarantee.
use aegis_core::traffic_privacy::rate_distortion::FiniteSamplerLaw;
use std::{
    io::{Read, Write},
    path::Path,
};

pub fn check(law: &FiniteSamplerLaw) -> Result<serde_json::Value, &'static str> {
    let (r, o, s) = (law.rows, law.outputs, law.secrets);
    if law.version != 1
        || law.denominator != 1 << 53
        || !(1..=128).contains(&r)
        || !(1..=32).contains(&o)
        || !(1..=16).contains(&s)
        || law.counts.len() != r * o
        || law.optimization_probabilities.len() != r * o
        || law.costs.len() != r * o
        || law.allowed.len() != r * o
        || law.input_joint.len() != s * r
        || law.active_rows.len() != r
        || law.rigorous_interval_certificate
        || law.input_joint.iter().any(|v| !v.is_finite() || *v < 0.0)
        || (law.input_joint.iter().sum::<f64>() - 1.0).abs() > 1e-10
        || law.costs.iter().any(|v| !v.is_finite() || *v < 0.0)
    {
        return Err("invalid finite sampler description");
    }
    let n = law.denominator;
    let mut actual = vec![0.0; r * o];
    let mut max_tv = 0.0_f64;
    for z in 0..r {
        let row = &law.optimization_probabilities[z * o..(z + 1) * o];
        let total: f64 = row.iter().sum();
        if row.iter().any(|v| !v.is_finite() || *v < 0.0) || (total - 1.0).abs() > 1e-10 {
            return Err("invalid optimization row");
        }
        let last = row.iter().rposition(|v| *v > 0.0).ok_or("empty row")?;
        let mut cdf = 0.0;
        let mut prior = 0;
        let mut tv = 0.0;
        for (y, probability) in row.iter().enumerate() {
            if *probability > 0.0 {
                cdf += probability / total;
            }
            // Independent integer binary search over the *actual* floating
            // predicate. Includes fallback, zeros, and strict '<' endpoints.
            let mut lo = prior;
            let mut hi = n;
            if *probability > 0.0 {
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if (mid as f64 / n as f64) < cdf {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
            } else {
                lo = prior;
            }
            if y == last {
                lo = n;
            }
            let count = lo - prior;
            let i = z * o + y;
            if count != law.counts[i] || (!law.allowed[i] && count != 0) {
                return Err("sampler count/support mismatch");
            }
            actual[i] = count as f64 / n as f64;
            tv += (actual[i] - probability).abs();
            prior = lo;
        }
        max_tv = max_tv.max(tv / 2.0);
    }
    let mut joint = vec![0.0; s * o];
    let mut cost = 0.0;
    let mut priors = vec![0.0; s];
    let mut outputs = vec![0.0; o];
    for (secret, prior) in priors.iter_mut().enumerate() {
        for z in 0..r {
            let p = law.input_joint[secret * r + z];
            *prior += p;
            for y in 0..o {
                let mass = p * actual[z * o + y];
                joint[secret * o + y] += mass;
                outputs[y] += mass;
                cost += mass * law.costs[z * o + y];
            }
        }
    }
    for z in 0..r {
        let active = (0..s).any(|secret| law.input_joint[secret * r + z] > 0.0);
        if active != law.active_rows[z] {
            return Err("inactive row mismatch");
        }
    }
    let mut mi = 0.0;
    for secret in 0..s {
        for y in 0..o {
            let q = joint[secret * o + y];
            if q > 0.0 {
                mi += q * (q / (priors[secret] * outputs[y])).log2();
            }
        }
    }
    for (actual, claimed) in [
        (mi.max(0.0), law.leakage_bits),
        (cost, law.expected_cost),
        (max_tv, law.maximum_row_tv_discrepancy),
    ] {
        if !claimed.is_finite() || (actual - claimed).abs() > 1e-12 * actual.abs().max(1.0) {
            return Err("diagnostic mismatch");
        }
    }
    Ok(
        serde_json::json!({"version":1,"scope":"inner_finite_sampler_law",
        "leakage_bits":mi.max(0.0),"expected_cost":cost,"maximum_row_tv_discrepancy":max_tv,
        "rigorous_interval_certificate":false,"whole_flow_guarantee":false}),
    )
}

pub fn run(input: &Path, output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err("sampler input exceeds 1 MiB".into());
    }
    let law = serde_json::from_slice(&bytes)?;
    let report = check(&law)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_sampler_checker_rejects_count_metric_and_support_mutations() {
        use aegis_core::traffic_privacy::rate_distortion::*;
        let p = Problem::label_blind(
            1,
            1,
            3,
            vec![1.0],
            vec![0.0; 3],
            vec![true, false, true],
            0.0,
        )
        .unwrap();
        let c = optimize(
            p,
            Limits {
                iterations: 100,
                smoothing: 1e-8,
                gap_bits: 0.001,
            },
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            || false,
        )
        .unwrap();
        let law = c.sampler_law().unwrap();
        check(&law).unwrap();
        let mut bad = law.clone();
        bad.counts[0] -= 1;
        bad.counts[1] += 1;
        assert!(check(&bad).is_err());
        let mut bad = law.clone();
        bad.leakage_bits = 0.1;
        assert!(check(&bad).is_err());
        let mut bad = law;
        bad.allowed[0] = false;
        assert!(check(&bad).is_err());
    }
}
