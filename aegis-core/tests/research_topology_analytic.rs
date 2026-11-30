use aegis_core::research_topology_analytic::{
    single_layer, solve, DegreeDistribution, Ensemble, SolverConfig,
};

fn config() -> SolverConfig {
    SolverConfig {
        tolerance: 1e-11,
        inner_iteration_cap: 1024,
        outer_iteration_cap: 512,
    }
}
fn er(a: f64, b: f64, retained: f64) -> Ensemble {
    Ensemble {
        a: DegreeDistribution::Poisson { mean: a },
        b: DegreeDistribution::Poisson { mean: b },
        retained,
        solver: config(),
    }
}

#[test]
fn eq9_to12_regular_reference_selects_least_branching_root_not_trivial_one() {
    let d = DegreeDistribution::Finite {
        probabilities: vec![0.0, 0.0, 0.0, 1.0],
    };
    let r = single_layer(&d, 0.75, &config()).unwrap();
    assert!(r.converged);
    assert!((r.f - 1.0 / 9.0).abs() < 1e-10);
    assert!((r.z - 1.0 / 3.0).abs() < 1e-10);
    assert!((r.giant_fraction_of_retained - 26.0 / 27.0).abs() < 1e-10);
    assert!(r.residual_eq10 <= config().tolerance);
}

#[test]
fn eq13_and14_match_independent_er_reduction_and_preserve_layer_symmetry() {
    for (a, b, p) in [(3.0, 3.0, 1.0), (3.0, 5.0, 0.9), (4.0, 4.0, 0.8)] {
        let r = solve(&er(a, b, p)).unwrap();
        assert!(r.converged, "{r:?}");
        let mut s = p;
        for _ in 0..2000 {
            s = p * (1.0 - (-a * s).exp()) * (1.0 - (-b * s).exp());
        }
        assert!((r.mutual_fraction_of_original.unwrap() - s).abs() < 1e-9);
        assert!(r.residual_eq13_a <= config().tolerance);
        assert!(r.residual_eq13_b <= config().tolerance);
        assert!(r.residual_eq14 <= config().tolerance);
        assert!(r.layer_a.residual_eq10 <= config().tolerance);
        assert!(r.layer_b.residual_eq10 <= config().tolerance);
        let swapped = solve(&er(b, a, p)).unwrap();
        assert!((r.x - swapped.y).abs() < 1e-10);
        assert!((r.y - swapped.x).abs() < 1e-10);
        assert_eq!(r.root_selection, "greatest_mutual_root_descending_from_p");
    }
}

#[test]
fn zero_is_not_selected_above_transition_and_subcritical_cascade_collapses() {
    assert_eq!(
        solve(&er(3.0, 3.0, 0.81))
            .unwrap()
            .mutual_fraction_of_original,
        Some(0.0)
    );
    let above = solve(&er(3.0, 3.0, 0.83)).unwrap();
    assert!(above.converged);
    assert!(above.mutual_fraction_of_original.unwrap() > 0.4);
    assert_eq!(
        solve(&er(3.0, 3.0, 0.0))
            .unwrap()
            .mutual_fraction_of_original,
        Some(0.0)
    );
    let isolates = DegreeDistribution::Finite {
        probabilities: vec![1.0],
    };
    let r = single_layer(&isolates, 1.0, &config()).unwrap();
    assert_eq!(r.giant_fraction_of_retained, 0.0);
    assert_eq!(
        single_layer(&DegreeDistribution::Poisson { mean: 3.0 }, 0.3, &config())
            .unwrap()
            .f,
        1.0
    );
}

#[test]
fn inner_and_outer_iteration_caps_never_certify_partial_root() {
    let mut c = er(3.0, 4.0, 0.9);
    c.solver.inner_iteration_cap = 1;
    let r = solve(&c).unwrap();
    assert!(!r.converged);
    assert!(r.mutual_fraction_of_original.is_none());
    assert!(!r.layer_a.converged);
    assert!(r.layer_a.residual_eq10 > c.solver.tolerance);
    c.solver = config();
    c.solver.outer_iteration_cap = 1;
    let r = solve(&c).unwrap();
    assert!(!r.converged);
    assert!(r.mutual_fraction_of_original.is_none());
    assert_eq!(r.iterations, 1);
    assert!(r.layer_a.converged && r.layer_b.converged);
}

#[test]
fn ensemble_and_work_budgets_refuse_invalid_or_degenerate_inputs() {
    for mean in [0.0, -1.0, f64::NAN, f64::INFINITY, 129.0] {
        assert!(solve(&er(mean, 3.0, 1.0)).is_err());
    }
    for p in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
        assert!(solve(&er(3.0, 3.0, p)).is_err());
    }
    for probabilities in [
        vec![],
        vec![0.2],
        vec![-0.1, 1.1],
        vec![f64::NAN],
        vec![0.0, 0.0, 1.0],
        vec![0.0; 130],
    ] {
        assert!(single_layer(
            &DegreeDistribution::Finite { probabilities },
            1.0,
            &config()
        )
        .is_err());
    }
    for solver in [
        SolverConfig {
            tolerance: 0.0,
            ..config()
        },
        SolverConfig {
            tolerance: f64::NAN,
            ..config()
        },
        SolverConfig {
            inner_iteration_cap: 0,
            ..config()
        },
        SolverConfig {
            outer_iteration_cap: 0,
            ..config()
        },
        SolverConfig {
            inner_iteration_cap: 8192,
            outer_iteration_cap: 2048,
            ..config()
        },
    ] {
        assert!(solve(&Ensemble {
            solver,
            ..er(3.0, 3.0, 1.0)
        })
        .is_err());
    }
    let bad = r#"{"kind":"poisson","mean":3.0,"observed":true}"#;
    assert!(serde_json::from_str::<DegreeDistribution>(bad).is_err());
}
