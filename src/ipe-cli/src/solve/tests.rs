use super::*;

fn ver(raw: &str) -> PublishedVersion {
    PublishedVersion::parse(raw).expect("a version")
}

fn name(raw: &str) -> PackageName {
    PackageName::parse(raw).expect("a package name")
}

fn req(raw: &str) -> VersionReq {
    VersionReq::parse(raw).expect("a requirement")
}

fn dep(target: &str, raw: &str) -> Dependency {
    Dependency {
        name: name(target),
        req: req(raw),
    }
}

fn deps(edges: &[(&str, &str)]) -> Vec<Dependency> {
    edges.iter().map(|(target, raw)| dep(target, raw)).collect()
}

fn root_of(edges: &[(&str, &str)]) -> Root {
    Root {
        requirements: deps(edges),
        locked: BTreeMap::new(),
    }
}

fn budget(steps: u32, terms: u32) -> SolverBudget {
    SolverBudget {
        steps: NonZeroU32::new(steps).expect("a non-zero step ceiling"),
        terms: NonZeroU32::new(terms).expect("a non-zero term ceiling"),
    }
}

/// An in-memory registry: each package's listed versions with their
/// dependencies, in insertion order.
#[derive(Clone, Debug, Default)]
struct Fixture {
    packages: BTreeMap<String, Vec<(PublishedVersion, Vec<Dependency>)>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FixtureError {
    Unknown,
    Refused(CandidatesRefusal),
}

impl Fixture {
    fn with(mut self, package: &str, version: &str, edges: &[(&str, &str)]) -> Self {
        self.packages
            .entry(package.to_owned())
            .or_default()
            .push((ver(version), deps(edges)));
        self
    }

    /// The same registry with every version list and dependency list reversed.
    fn reversed(&self) -> Self {
        let packages = self
            .packages
            .iter()
            .map(|(package, listed)| {
                let listed: Vec<(PublishedVersion, Vec<Dependency>)> = listed
                    .iter()
                    .rev()
                    .map(|(version, edges)| {
                        (version.clone(), edges.iter().rev().cloned().collect())
                    })
                    .collect();
                (package.clone(), listed)
            })
            .collect();
        Self { packages }
    }
}

impl Catalog for Fixture {
    type Error = FixtureError;

    fn candidates(&mut self, package: &PackageName) -> Result<Candidates, FixtureError> {
        let listed = self
            .packages
            .get(package.as_str())
            .ok_or(FixtureError::Unknown)?;
        Candidates::new(listed.iter().map(|(version, _)| version.clone()).collect())
            .map_err(FixtureError::Refused)
    }

    fn deps(
        &mut self,
        package: &PackageName,
        version: &PublishedVersion,
    ) -> Result<Vec<Dependency>, FixtureError> {
        self.packages
            .get(package.as_str())
            .and_then(|listed| listed.iter().find(|(listed, _)| listed == version))
            .map(|(_, edges)| edges.clone())
            .ok_or(FixtureError::Unknown)
    }
}

fn run(fixture: &Fixture, root: &Root) -> Result<Solved, SolveError<FixtureError>> {
    solve(&mut fixture.clone(), root, PACKAGE_SOLVE)
}

fn chosen(pairs: &[(&str, &str)]) -> BTreeMap<PackageName, PublishedVersion> {
    pairs
        .iter()
        .map(|(package, version)| (name(package), ver(version)))
        .collect()
}

fn diamond() -> (Fixture, Root) {
    let fixture = Fixture::default()
        .with("a", "1.0.0", &[("c", "^1")])
        .with("b", "1.0.0", &[("c", "^2")])
        .with("c", "1.0.0", &[])
        .with("c", "2.0.0", &[]);
    (fixture, root_of(&[("a", "^1"), ("b", "^1")]))
}

fn backtracking() -> (Fixture, Root) {
    let fixture = Fixture::default()
        .with("a", "1.0.0", &[])
        .with("a", "1.1.0", &[("x", "^1")])
        .with("x", "1.0.0", &[("c", "^2")])
        .with("b", "1.0.0", &[("c", "^1")])
        .with("c", "1.0.0", &[])
        .with("c", "2.0.0", &[]);
    (fixture, root_of(&[("a", "^1"), ("b", "^1")]))
}

fn facts(report: &ConflictReport) -> Vec<&Fact> {
    report
        .steps
        .iter()
        .flat_map(|step| &step.because)
        .filter_map(|reason| match reason {
            Reason::Fact(fact) => Some(fact),
            Reason::Step(_) => None,
        })
        .collect()
}

fn requires(requester: Requester, package: &str, raw: &str) -> Fact {
    Fact::Requires {
        requester,
        package: name(package),
        req: req(raw),
    }
}

#[test]
fn an_unsatisfiable_diamond_names_each_requester() {
    let (fixture, root) = diamond();
    let report = conflict(run(&fixture, &root));
    let cited = facts(&report);
    let needs_c_one = requires(
        Requester::Package {
            name: name("a"),
            version: ver("1.0.0"),
        },
        "c",
        "^1",
    );
    let needs_c_two = requires(
        Requester::Package {
            name: name("b"),
            version: ver("1.0.0"),
        },
        "c",
        "^2",
    );
    assert!(cited.contains(&&needs_c_one), "{report:?}");
    assert!(cited.contains(&&needs_c_two), "{report:?}");
    assert!(report.relax.contains(&dep("a", "^1")), "{report:?}");
    assert!(report.relax.contains(&dep("b", "^1")), "{report:?}");
    let last = report.steps.last().expect("a final step");
    assert!(is_terminal_conclusion(&last.conclusion), "{report:?}");
    for (position, step) in report.steps.iter().enumerate() {
        let number = u32::try_from(position + 1).expect("a small step number");
        assert_eq!(step.number.get(), number);
        for reason in &step.because {
            if let Reason::Step(cited) = reason {
                assert!(cited.get() < number, "a step cites only earlier steps");
            }
        }
    }
}

/// The conflict report of a solve that must end in a version conflict.
fn conflict(outcome: Result<Solved, SolveError<FixtureError>>) -> ConflictReport {
    let error = outcome.expect_err("a version conflict");
    if let SolveError::VersionConflict(report) = error {
        Some(report)
    } else {
        None
    }
    .expect("a version conflict report")
}

fn is_terminal_conclusion(conclusion: &[ReportTerm]) -> bool {
    match conclusion {
        [] => true,
        [only] => only.subject == Subject::Project && only.positive,
        _ => false,
    }
}

#[test]
fn a_conflict_learned_late_backtracks_to_the_older_version() {
    let (fixture, root) = backtracking();
    let solved = run(&fixture, &root).expect("a solution");
    assert_eq!(
        solved.solution.chosen,
        chosen(&[("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0")])
    );
}

fn three_releases() -> Fixture {
    Fixture::default()
        .with("a", "1.0.0", &[])
        .with("a", "1.1.0", &[])
        .with("a", "1.2.0", &[])
}

#[test]
fn the_locked_version_is_kept_while_allowed_else_the_highest_wins() {
    let fixture = three_releases();
    let mut root = root_of(&[("a", "^1")]);
    let unlocked = run(&fixture, &root).expect("a solution");
    assert_eq!(unlocked.solution.chosen, chosen(&[("a", "1.2.0")]));

    root.locked.insert(name("a"), ver("1.1.0"));
    let locked = run(&fixture, &root).expect("a solution");
    assert_eq!(locked.solution.chosen, chosen(&[("a", "1.1.0")]));

    root.locked.insert(name("a"), ver("0.9.0"));
    let unlisted = run(&fixture, &root).expect("a solution");
    assert_eq!(unlisted.solution.chosen, chosen(&[("a", "1.2.0")]));

    let narrowed = Root {
        requirements: deps(&[("a", "=1.0.0")]),
        locked: chosen(&[("a", "1.1.0")]),
    };
    let disallowed = run(&fixture, &narrowed).expect("a solution");
    assert_eq!(disallowed.solution.chosen, chosen(&[("a", "1.0.0")]));
}

#[test]
fn a_prerelease_is_chosen_only_when_a_requirement_names_it() {
    let fixture = Fixture::default()
        .with("a", "1.0.0", &[])
        .with("a", "1.1.0-beta.1", &[]);
    let plain = run(&fixture, &root_of(&[("a", "^1")])).expect("a solution");
    assert_eq!(plain.solution.chosen, chosen(&[("a", "1.0.0")]));
    let named = run(&fixture, &root_of(&[("a", ">=1.1.0-beta.1")])).expect("a solution");
    assert_eq!(named.solution.chosen, chosen(&[("a", "1.1.0-beta.1")]));
}

#[test]
fn the_step_ceiling_admits_exactly_the_steps_a_solve_needs() {
    let (fixture, root) = backtracking();
    let used = run(&fixture, &root).expect("a solution").used;
    let terms = PACKAGE_SOLVE.terms.get();
    let at = solve(&mut fixture.clone(), &root, budget(used.steps, terms));
    assert_eq!(at.map(|solved| solved.used), Ok(used));
    let under = solve(&mut fixture.clone(), &root, budget(used.steps - 1, terms));
    assert!(
        matches!(
            under,
            Err(SolveError::WorkExceeded {
                kind: WorkKind::Steps,
                ceiling,
                ..
            }) if ceiling.get() == used.steps - 1
        ),
        "{under:?}"
    );
}

#[test]
fn the_term_ceiling_admits_exactly_the_terms_a_solve_stores() {
    let (fixture, root) = backtracking();
    let used = run(&fixture, &root).expect("a solution").used;
    let steps = PACKAGE_SOLVE.steps.get();
    let at = solve(&mut fixture.clone(), &root, budget(steps, used.terms));
    assert_eq!(at.map(|solved| solved.used), Ok(used));
    let under = solve(&mut fixture.clone(), &root, budget(steps, used.terms - 1));
    assert!(
        matches!(
            under,
            Err(SolveError::WorkExceeded {
                kind: WorkKind::Terms,
                ceiling,
                ..
            }) if ceiling.get() == used.terms - 1
        ),
        "{under:?}"
    );
}

#[test]
fn the_outcome_is_the_same_every_run_and_in_any_catalog_order() {
    for (fixture, root) in [backtracking(), diamond()] {
        let first = run(&fixture, &root);
        assert_eq!(run(&fixture, &root), first);
        assert_eq!(run(&fixture.reversed(), &root), first);
        let mut flipped = root.clone();
        flipped.requirements.reverse();
        assert_eq!(run(&fixture, &flipped), first);
    }
}

// ── Exhaustive comparison against brute force ───────────────────────────────

const VERSIONS: [&str; 3] = ["1.0.0", "1.1.0", "2.0.0"];
const SHAPES: [&str; 5] = ["^1", "^2", "=1.0.0", ">=1.1.0", "<1.0.0"];
const NAMES: [&str; 3] = ["a", "b", "c"];

/// Every package absent or at one listed version, as a map of the present ones.
fn assignments() -> Vec<BTreeMap<String, PublishedVersion>> {
    let options: Vec<Option<PublishedVersion>> = std::iter::once(None)
        .chain(VERSIONS.iter().map(|raw| Some(ver(raw))))
        .collect();
    let mut all = vec![BTreeMap::new()];
    for package in NAMES {
        all = all
            .into_iter()
            .flat_map(|partial| {
                options.iter().map(move |option| {
                    let mut next = partial.clone();
                    if let Some(version) = option {
                        next.insert(package.to_owned(), version.clone());
                    }
                    next
                })
            })
            .collect();
    }
    all
}

fn met(pick: &BTreeMap<String, PublishedVersion>, edge: &Dependency) -> bool {
    pick.get(edge.name.as_str())
        .is_some_and(|version| edge.req.matches(version.as_semver()))
}

/// Whether `pick` meets the project's requirements and every requirement of
/// every package it selects.
fn valid(fixture: &Fixture, root: &Root, pick: &BTreeMap<String, PublishedVersion>) -> bool {
    root.requirements.iter().all(|edge| met(pick, edge))
        && pick.iter().all(|(package, version)| {
            fixture
                .packages
                .get(package)
                .and_then(|listed| listed.iter().find(|(listed, _)| listed == version))
                .is_some_and(|(_, edges)| edges.iter().all(|edge| met(pick, edge)))
        })
}

/// Every edge choice for one listed version: none, or one of the shapes.
fn edge_choices() -> Vec<Option<&'static str>> {
    std::iter::once(None)
        .chain(SHAPES.iter().copied().map(Some))
        .collect()
}

/// Every assignment of an edge choice to each of the three versions.
fn per_version_choices() -> Vec<[Option<&'static str>; 3]> {
    let choices = edge_choices();
    let mut all = Vec::new();
    for first in &choices {
        for second in &choices {
            for third in &choices {
                all.push([*first, *second, *third]);
            }
        }
    }
    all
}

/// Add `package` at every version, each version's edge to `target` given by
/// `edges` (one per version).
fn add_package(
    mut fixture: Fixture,
    package: &str,
    target: &str,
    edges: [Option<&str>; 3],
) -> Fixture {
    for (version, edge) in VERSIONS.iter().zip(edges) {
        let declared: Vec<(&str, &str)> = edge.map(|shape| (target, shape)).into_iter().collect();
        fixture = fixture.with(package, version, &declared);
    }
    fixture
}

fn leaf(fixture: Fixture, package: &str) -> Fixture {
    add_package(fixture, package, package, [None; 3])
}

#[derive(Default)]
struct Tally {
    instances: u32,
    solved: u32,
    refused: u32,
}

impl Tally {
    /// Solve one instance and compare the outcome with the brute force.
    fn check(
        &mut self,
        fixture: &Fixture,
        root: &Root,
        picks: &[BTreeMap<String, PublishedVersion>],
    ) {
        self.instances += 1;
        let expected = picks.iter().any(|pick| valid(fixture, root, pick));
        let outcome = run(fixture, root);
        assert!(
            matches!(outcome, Ok(_) | Err(SolveError::VersionConflict(_))),
            "unexpected {outcome:?} for {root:?} over {fixture:?}"
        );
        let found = outcome.as_ref().ok().map(|solved| {
            solved
                .solution
                .chosen
                .iter()
                .map(|(package, version)| (package.as_str().to_owned(), version.clone()))
                .collect::<BTreeMap<_, _>>()
        });
        assert_eq!(
            found.is_some(),
            expected,
            "{outcome:?} for {root:?} over {fixture:?}"
        );
        if let Some(pick) = found {
            assert!(
                valid(fixture, root, &pick),
                "{pick:?} for {root:?} over {fixture:?}"
            );
            self.solved += 1;
        } else {
            self.refused += 1;
        }
    }
}

/// The project needs `a` and `b`; `a`'s versions each pick an edge to `c`,
/// `b`'s versions share one.
fn diamonds(tally: &mut Tally, picks: &[BTreeMap<String, PublishedVersion>]) {
    for first_shape in SHAPES {
        for second_shape in SHAPES {
            let root = root_of(&[("a", first_shape), ("b", second_shape)]);
            for fan in per_version_choices() {
                for shared in edge_choices() {
                    let fixture = add_package(Fixture::default(), "a", "c", fan);
                    let fixture = add_package(fixture, "b", "c", [shared; 3]);
                    tally.check(&leaf(fixture, "c"), &root, picks);
                }
            }
        }
    }
}

/// The project needs `a`, which needs `b`, which needs `c`; `first_varies`
/// picks which link varies per version while the other is shared.
fn chains(tally: &mut Tally, picks: &[BTreeMap<String, PublishedVersion>], first_varies: bool) {
    for shape in SHAPES {
        let root = root_of(&[("a", shape)]);
        for varying in per_version_choices() {
            for shared in edge_choices() {
                let (upper, lower) = if first_varies {
                    (varying, [shared; 3])
                } else {
                    ([shared; 3], varying)
                };
                let fixture = add_package(Fixture::default(), "a", "b", upper);
                let fixture = add_package(fixture, "b", "c", lower);
                tally.check(&leaf(fixture, "c"), &root, picks);
            }
        }
    }
}

#[test]
fn every_small_instance_agrees_with_a_brute_force_search() {
    let picks = assignments();
    assert_eq!(picks.len(), 64);
    let mut tally = Tally::default();
    diamonds(&mut tally, &picks);
    chains(&mut tally, &picks, true);
    chains(&mut tally, &picks, false);
    assert_eq!(tally.instances, 5 * 5 * 216 * 6 + 2 * 5 * 216 * 6);
    assert!(tally.solved > 0 && tally.refused > 0);
}

// ── The conflict report ─────────────────────────────────────────────────────

#[test]
fn a_shared_derivation_is_stated_once() {
    let packages = Packages(vec![
        PkgInfo {
            name: None,
            versions: Vec::new(),
            len: 1,
        },
        PkgInfo {
            name: Some(name("a")),
            versions: vec![ver("1.0.0")],
            len: 1,
        },
    ]);
    let mut arena = Arena::new(NonZeroU32::MAX);
    let project = vec![Term {
        pkg: ROOT,
        positive: true,
        set: VersionSet::full(1),
    }];
    let mut id = arena
        .push(Incompatibility {
            terms: project.clone(),
            cause: Cause::Dependency {
                from: ROOT,
                version: 0,
                to: PkgId(1),
                req: req("^1"),
            },
        })
        .expect("room in the arena");
    let depth = 40;
    for _ in 0..depth {
        id = arena
            .push(Incompatibility {
                terms: project.clone(),
                cause: Cause::Derived(id, id),
            })
            .expect("room in the arena");
    }
    let report = build_report(&arena, &packages, id).expect("a report");
    assert_eq!(report.steps.len(), depth);
    assert_eq!(report.relax, vec![dep("a", "^1")]);
    let last = report.steps.last().expect("a final step");
    let previous = StepNumber(u32::try_from(depth - 1).expect("a small depth"));
    assert_eq!(
        last.because,
        vec![Reason::Step(previous), Reason::Step(previous)]
    );
}

#[test]
fn a_requirement_no_version_matches_lists_the_versions_that_exist() {
    let fixture = Fixture::default()
        .with("a", "1.0.0", &[])
        .with("a", "2.0.0", &[]);
    let report = conflict(run(&fixture, &root_of(&[("a", "^3")])));
    let expected = Fact::NoMatch {
        requester: Requester::Project,
        package: name("a"),
        req: req("^3"),
        listed: vec![ver("1.0.0"), ver("2.0.0")],
    };
    assert!(facts(&report).contains(&&expected), "{report:?}");
    assert_eq!(report.relax, vec![dep("a", "^3")]);
}

// ── Ceilings and refusals ───────────────────────────────────────────────────

fn patch_releases(count: u64) -> Vec<PublishedVersion> {
    (0..count)
        .map(|patch| PublishedVersion::new(0, 0, patch))
        .collect()
}

#[test]
fn the_version_ceiling_admits_the_last_legal_count_and_refuses_one_more() {
    let ceiling = u64::try_from(MAX_ENTRY_VERSIONS).expect("a small ceiling");
    assert!(Candidates::new(patch_releases(ceiling)).is_ok());
    assert_eq!(
        Candidates::new(patch_releases(ceiling + 1)),
        Err(CandidatesRefusal::TooMany {
            listed: MAX_ENTRY_VERSIONS + 1
        })
    );
    let mut fixture = Fixture::default();
    for version in patch_releases(ceiling) {
        fixture = fixture.with("a", &version.to_string(), &[]);
    }
    let solved = run(&fixture, &root_of(&[("a", ">=0.0.0")])).expect("a solution");
    let highest = PublishedVersion::new(0, 0, ceiling - 1);
    assert_eq!(solved.solution.chosen.get(&name("a")), Some(&highest));
    let over = fixture.with("a", &PublishedVersion::new(0, 0, ceiling).to_string(), &[]);
    assert_eq!(
        run(&over, &root_of(&[("a", ">=0.0.0")])),
        Err(SolveError::Catalog(FixtureError::Refused(
            CandidatesRefusal::TooMany {
                listed: MAX_ENTRY_VERSIONS + 1
            }
        )))
    );
}

#[test]
fn a_version_listed_twice_is_refused() {
    assert_eq!(
        Candidates::new(vec![ver("1.0.0"), ver("2.0.0"), ver("1.0.0")]),
        Err(CandidatesRefusal::Duplicate {
            version: ver("1.0.0")
        })
    );
}

/// A project requiring `count` independent packages `p00`, `p01`, ….
fn wide(count: u16) -> (Fixture, Root) {
    let names: Vec<String> = (0..count).map(|index| format!("p{index:02}")).collect();
    let mut fixture = Fixture::default();
    for package in &names {
        fixture = fixture.with(package, "1.0.0", &[]);
    }
    let edges: Vec<(&str, &str)> = names
        .iter()
        .map(|package| (package.as_str(), "^1"))
        .collect();
    (fixture, root_of(&edges))
}

#[test]
fn the_dependency_ceiling_admits_the_last_legal_count_and_refuses_one_more() {
    let ceiling = MAX_DEPENDENCIES.get();
    let (fixture, root) = wide(ceiling);
    let solved = run(&fixture, &root).expect("a solution");
    assert_eq!(solved.solution.chosen.len(), usize::from(ceiling));
    let (fixture, root) = wide(ceiling + 1);
    assert_eq!(
        run(&fixture, &root),
        Err(SolveError::TooManyDependencies {
            ceiling: MAX_DEPENDENCIES,
            package: name(&format!("p{ceiling:02}")),
        })
    );
}

#[test]
fn a_dependency_cycle_is_refused_with_its_path() {
    let fixture =
        Fixture::default()
            .with("a", "1.0.0", &[("b", "^1")])
            .with("b", "1.0.0", &[("a", "^1")]);
    assert_eq!(
        run(&fixture, &root_of(&[("a", "^1")])),
        Err(SolveError::DependencyCycle {
            path: vec![name("a"), name("b"), name("a")]
        })
    );
}

#[test]
fn a_package_the_catalog_does_not_know_is_its_refusal() {
    let fixture = Fixture::default().with("a", "1.0.0", &[("missing", "^1")]);
    assert_eq!(
        run(&fixture, &root_of(&[("a", "^1")])),
        Err(SolveError::Catalog(FixtureError::Unknown))
    );
}
