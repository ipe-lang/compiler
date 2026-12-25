//! The solver's refusals as catalog text.
//!
//! A version conflict is shown as its numbered derivation, at most
//! [`MAX_REPORT_STEPS`] steps (the last ones, which reach the conclusion;
//! earlier ones are counted, not shown), followed by the project requirements
//! to relax. Every word comes from the message catalog, and every value a
//! registry entry supplied is placed through it, so it is terminal-safe.

use crate::CliError;
use crate::dep_library::{self, DepRefusalKind};
use crate::package_name::PackageName;
use crate::published_version::PublishedVersion;
use crate::text::{self, Message};

use super::{
    CandidatesRefusal, ConflictReport, Fact, Reason, ReportStep, ReportTerm, Requester, SolveError,
    Subject, WorkKind,
};

/// The most derivation steps a conflict report shows.
pub const MAX_REPORT_STEPS: usize = 32;

/// The command error a failed solve over a catalog whose refusals are
/// [`CliError`]s reports: a catalog refusal as it is, the rest as catalog text.
#[must_use]
pub fn refusal(error: SolveError<CliError>) -> CliError {
    match error {
        SolveError::Catalog(error) => error,
        SolveError::TooManyDependencies { ceiling, package } => dep_library::refused(
            &package,
            DepRefusalKind::ClosureTooLarge {
                max: usize::from(ceiling.get()),
            },
        ),
        SolveError::WorkExceeded {
            kind,
            ceiling,
            package,
        } => CliError::Resolve(text::msg::solve_work_exceeded(
            &ceiling,
            &work_unit(kind),
            &subject(&package),
        )),
        SolveError::VersionConflict(report) => CliError::Resolve(conflict(&report)),
        SolveError::DependencyCycle { path } => match path.first().cloned() {
            Some(first) => dep_library::refused(&first, DepRefusalKind::DependencyCycle { path }),
            None => CliError::Resolve(text::msg::solve_internal()),
        },
        SolveError::Internal => CliError::Resolve(text::msg::solve_internal()),
    }
}

/// The refusal of the listed versions of `name`.
#[must_use]
pub fn candidates_refusal(name: &PackageName, refusal: &CandidatesRefusal) -> CliError {
    CliError::Resolve(match refusal {
        CandidatesRefusal::TooMany { listed } => {
            text::msg::solve_candidates_too_many(name, listed, &crate::index::MAX_ENTRY_VERSIONS)
        }
        CandidatesRefusal::Duplicate { version } => {
            text::msg::solve_candidates_duplicate(name, version)
        }
    })
}

/// A version-conflict report: its head, the elided-step count when there is
/// one, the last [`MAX_REPORT_STEPS`] steps, and the relax remedy.
#[must_use]
pub fn conflict(report: &ConflictReport) -> Message {
    let elided = report.steps.len().saturating_sub(MAX_REPORT_STEPS);
    let mut lines = vec![text::msg::solve_conflict()];
    if elided > 0 {
        lines.push(text::msg::solve_steps_elided(&elided));
    }
    lines.extend(report.steps.iter().skip(elided).map(step));
    if !report.relax.is_empty() {
        let reqs = report
            .relax
            .iter()
            .map(|dep| format!("`{} {}`", dep.name.as_str(), dep.req))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(text::msg::solve_relax(&reqs));
    }
    Message::lines(lines)
}

/// One numbered step: its premises and what cannot hold together.
fn step(step: &ReportStep) -> Message {
    let because = joined(step.because.iter().map(reason), "; ");
    let number = step.number.get();
    let concludes = step
        .conclusion
        .iter()
        .all(|term| term.subject == Subject::Project);
    if concludes {
        text::msg::solve_step_final(&number, &because)
    } else {
        let terms = joined(step.conclusion.iter().map(term), ", ");
        text::msg::solve_step(&number, &because, &terms)
    }
}

/// The text of `parts`, separated by `separator`.
fn joined(parts: impl Iterator<Item = Message>, separator: &str) -> String {
    parts
        .map(|part| part.as_str().to_owned())
        .collect::<Vec<_>>()
        .join(separator)
}

/// One premise.
fn reason(reason: &Reason) -> Message {
    match reason {
        Reason::Step(number) => text::msg::solve_reason_step(&number.get()),
        Reason::Fact(Fact::Project) => text::msg::solve_fact_project(),
        Reason::Fact(Fact::Requires {
            requester: by,
            package,
            req,
        }) => text::msg::solve_fact_requires(&requester(by), package, req),
        Reason::Fact(Fact::NoMatch {
            requester: by,
            package,
            req,
            listed,
        }) => text::msg::solve_fact_no_match(&requester(by), package, req, &versions(listed)),
    }
}

/// One conclusion term.
fn term(term: &ReportTerm) -> Message {
    match &term.subject {
        Subject::Project => text::msg::solve_project(),
        Subject::Package(_) if term.positive => {
            text::msg::solve_term_selected(&subject(&term.subject), &versions(&term.versions))
        }
        Subject::Package(_) => {
            text::msg::solve_term_excluded(&subject(&term.subject), &versions(&term.versions))
        }
    }
}

/// The project or a package, as a report names it.
fn subject(subject: &Subject) -> Message {
    match subject {
        Subject::Project => text::msg::solve_project(),
        Subject::Package(name) => text::msg::solve_package(name),
    }
}

/// Who states a requirement.
fn requester(requester: &Requester) -> Message {
    match requester {
        Requester::Project => text::msg::solve_project(),
        Requester::Package { name, version } => text::msg::solve_requester(name, version),
    }
}

/// A version list, or its empty word.
fn versions(versions: &[PublishedVersion]) -> String {
    if versions.is_empty() {
        text::solve_versions_none().to_owned()
    } else {
        versions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The unit of a work ceiling.
const fn work_unit(kind: WorkKind) -> &'static str {
    match kind {
        WorkKind::Steps => text::solve_work_steps(),
        WorkKind::Terms => text::solve_work_terms(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solve::{Dependency, StepNumber};

    fn pn(name: &str) -> PackageName {
        PackageName::parse(name).expect("fixture name")
    }

    fn v(text: &str) -> PublishedVersion {
        PublishedVersion::parse(text).expect("fixture version")
    }

    /// A report of `count` steps, each requiring `b` from `a`, ending at the project.
    fn report_of(count: u32) -> ConflictReport {
        let steps = (1..=count)
            .map(|n| ReportStep {
                number: StepNumber(n),
                because: vec![Reason::Fact(Fact::Requires {
                    requester: Requester::Package {
                        name: pn("a"),
                        version: v("1.0.0"),
                    },
                    package: pn("b"),
                    req: "^2".parse().expect("req"),
                })],
                conclusion: if n == count {
                    Vec::new()
                } else {
                    vec![ReportTerm {
                        subject: Subject::Package(pn("a")),
                        positive: true,
                        versions: vec![v("1.0.0")],
                    }]
                },
            })
            .collect();
        ConflictReport {
            steps,
            relax: vec![Dependency {
                name: pn("a"),
                req: "^1".parse().expect("req"),
            }],
        }
    }

    /// A report names each premise, the conclusion, and the relax remedy.
    #[test]
    fn a_conflict_report_names_the_chain_and_the_remedy() {
        let text = conflict(&report_of(2)).as_str().to_owned();
        assert!(text.starts_with(text::solve_conflict()), "{text}");
        assert!(
            text.contains("1. Because `a` 1.0.0 requires `b` ^2"),
            "{text}"
        );
        assert!(text.contains("`a` at 1.0.0"), "{text}");
        assert!(text.contains("2. Because"), "{text}");
        assert!(text.contains("the project cannot be resolved"), "{text}");
        assert!(text.contains("`a ^1`"), "{text}");
        assert!(!text.contains("omitted"), "{text}");
    }

    /// A report past the step ceiling shows the last steps and counts the rest.
    #[test]
    fn a_long_conflict_report_elides_its_earliest_steps() {
        let total = u32::try_from(MAX_REPORT_STEPS).expect("small") + 3;
        let text = conflict(&report_of(total)).as_str().to_owned();
        assert!(text.contains("(3 earlier steps omitted)"), "{text}");
        assert!(!text.contains("\n3. Because"), "{text}");
        assert!(text.contains("\n4. Because"), "{text}");
        assert!(text.contains(&format!("\n{total}. Because")), "{text}");
        let shown = text
            .lines()
            .filter(|line| line.contains(". Because"))
            .count();
        assert_eq!(shown, MAX_REPORT_STEPS, "{text}");
    }

    /// A report at the step ceiling elides nothing.
    #[test]
    fn a_conflict_report_at_the_ceiling_elides_nothing() {
        let total = u32::try_from(MAX_REPORT_STEPS).expect("small");
        let text = conflict(&report_of(total)).as_str().to_owned();
        assert!(!text.contains("omitted"), "{text}");
        assert!(text.contains("\n1. Because"), "{text}");
    }

    /// A catalog refusal passes through unchanged; a cycle is the dependency refusal.
    #[test]
    fn solve_refusals_keep_their_typed_errors() {
        let passed = refusal(SolveError::Catalog(CliError::Resolve(
            text::msg::solve_internal(),
        )));
        assert!(matches!(passed, CliError::Resolve(_)), "{passed:?}");
        let cycle = refusal(SolveError::DependencyCycle {
            path: vec![pn("a"), pn("b"), pn("a")],
        });
        assert!(
            matches!(
                &cycle,
                CliError::DependencyRefused(refused)
                    if matches!(refused.kind(), DepRefusalKind::DependencyCycle { .. })
            ),
            "{cycle:?}"
        );
    }
}
