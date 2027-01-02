//! The version solver: one version for every package a project's requirements
//! reach, or a proof that no such choice exists.
//!
//! `PubGrub` (unit propagation, conflict-driven learning with backjumping,
//! decisions) over finite version sets. A package's universe is its listed
//! versions, sorted ascending and capped at [`MAX_ENTRY_VERSIONS`], so a term's
//! version set is a bitset over that universe: a requirement is the set of
//! listed versions [`VersionReq::matches`] accepts, and complement and
//! intersection are word-wise operations. `VersionReq::matches` stays the one
//! matcher; there is no range algebra to drift from it.
//!
//! The core is pure. Every listed version and dependency list comes through a
//! [`Catalog`], so the solve sees one registry state and is tested without I/O.
//! The work is bounded by [`SolverBudget`] (steps and stored terms) and the
//! package count by [`MAX_DEPENDENCIES`]. Propagation, conflict resolution, the
//! cycle check and the conflict report are iterative: no recursion depth is
//! chosen by input. Every map is a `BTreeMap` and every input list is sorted
//! before use, so the same catalog and root give the same outcome.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroU32};

use semver::VersionReq;

use crate::index::MAX_ENTRY_VERSIONS;
use crate::package_name::PackageName;
use crate::published_version::PublishedVersion;

/// The most distinct packages one solve may touch (the project excluded), and
/// so the most a dependency closure may hold.
pub const MAX_DEPENDENCIES: NonZeroU16 = NonZeroU16::MIN.saturating_add(63);

/// The work ceilings of one solve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolverBudget {
    /// Propagation passes, decisions and conflict-resolution iterations.
    pub steps: NonZeroU32,
    /// Terms stored across every incompatibility the solve records; this bounds
    /// the solver's memory.
    pub terms: NonZeroU32,
}

/// The production solve budget.
pub const PACKAGE_SOLVE: SolverBudget = SolverBudget {
    steps: NonZeroU32::MIN.saturating_add(49_999),
    terms: NonZeroU32::MIN.saturating_add(249_999),
};

const WORD_BITS: usize = 64;
/// Words in a version bitset, derived from the version ceiling so every listed
/// version has a bit.
const WORDS: usize = MAX_ENTRY_VERSIONS.div_ceil(WORD_BITS);

// ── Inputs ──────────────────────────────────────────────────────────────────

/// The listed versions of one package: ascending, unique, at most
/// [`MAX_ENTRY_VERSIONS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidates(Vec<PublishedVersion>);

impl Candidates {
    /// Admit a package's listed versions.
    ///
    /// # Errors
    /// [`CandidatesRefusal::TooMany`] past [`MAX_ENTRY_VERSIONS`];
    /// [`CandidatesRefusal::Duplicate`] when a version is listed twice.
    pub fn new(mut versions: Vec<PublishedVersion>) -> Result<Self, CandidatesRefusal> {
        if versions.len() > MAX_ENTRY_VERSIONS {
            return Err(CandidatesRefusal::TooMany {
                listed: versions.len(),
            });
        }
        versions.sort();
        let duplicate = versions.windows(2).find_map(|pair| match pair {
            [first, second] if first == second => Some(first.clone()),
            _ => None,
        });
        if let Some(version) = duplicate {
            return Err(CandidatesRefusal::Duplicate { version });
        }
        Ok(Self(versions))
    }
}

/// Why a package's listed versions cannot enter a solve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidatesRefusal {
    /// More versions than [`MAX_ENTRY_VERSIONS`].
    TooMany { listed: usize },
    /// One version listed twice.
    Duplicate { version: PublishedVersion },
}

/// One requirement edge: a package name and the versions it accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub name: PackageName,
    pub req: VersionReq,
}

/// Where the solver reads listed versions and dependency lists.
pub trait Catalog {
    /// Why the catalog cannot answer.
    type Error;

    /// The listed versions of `package`.
    ///
    /// # Errors
    /// The catalog's own refusal (an unknown package, an unreadable entry).
    fn candidates(&mut self, package: &PackageName) -> Result<Candidates, Self::Error>;

    /// The dependencies `package` at `version` declares.
    ///
    /// # Errors
    /// The catalog's own refusal.
    fn deps(
        &mut self,
        package: &PackageName,
        version: &PublishedVersion,
    ) -> Result<Vec<Dependency>, Self::Error>;
}

/// The project's side of a solve: its direct requirements and the versions its
/// old lock prefers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Root {
    pub requirements: Vec<Dependency>,
    pub locked: BTreeMap<PackageName, PublishedVersion>,
}

// ── Outputs ─────────────────────────────────────────────────────────────────

/// One chosen version per package the project's requirements reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Solution {
    pub chosen: BTreeMap<PackageName, PublishedVersion>,
}

/// The work a solve spent, in the units of [`SolverBudget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkUsed {
    pub steps: u32,
    pub terms: u32,
}

/// A successful solve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Solved {
    pub solution: Solution,
    pub used: WorkUsed,
}

/// The project or one package, as a report names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// The project being resolved (its `package.ipe`).
    Project,
    Package(PackageName),
}

/// Who states a requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requester {
    /// The project's own `package.ipe`.
    Project,
    Package {
        name: PackageName,
        version: PublishedVersion,
    },
}

/// Which ceiling of [`SolverBudget`] a solve crossed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkKind {
    Steps,
    Terms,
}

/// Why a solve produced no solution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolveError<E> {
    /// The catalog refused a read.
    Catalog(E),
    /// The solve reached more than [`MAX_DEPENDENCIES`] packages; `package` is
    /// the first one past the ceiling.
    TooManyDependencies {
        ceiling: NonZeroU16,
        package: PackageName,
    },
    /// A work ceiling was crossed while `package` was being decided.
    WorkExceeded {
        kind: WorkKind,
        ceiling: NonZeroU32,
        package: Subject,
    },
    /// No choice of versions satisfies every requirement.
    VersionConflict(ConflictReport),
    /// The chosen versions depend on each other in a cycle; `path` starts and
    /// ends at the same package.
    DependencyCycle { path: Vec<PackageName> },
    /// The solver broke one of its own invariants.
    Internal,
}

/// The derivation of an unsatisfiable requirement set, one numbered step per
/// derived fact. A step used twice is stated once and cited by its number, so
/// the report is linear in the solver's work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictReport {
    /// In citation order: a step cites only earlier steps. The last step
    /// concludes the project cannot be resolved.
    pub steps: Vec<ReportStep>,
    /// The project's direct requirements the derivation rests on: relaxing or
    /// removing one of them is the remedy.
    pub relax: Vec<Dependency>,
}

/// The number of a [`ReportStep`], starting at 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StepNumber(u32);

impl StepNumber {
    /// The step's number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// One derived fact: its premises and what cannot hold together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportStep {
    pub number: StepNumber,
    pub because: Vec<Reason>,
    /// Terms that cannot all hold at once. An empty list, or the project alone,
    /// means the project cannot be resolved.
    pub conclusion: Vec<ReportTerm>,
}

/// A premise of a step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    Fact(Fact),
    Step(StepNumber),
}

/// A fact read from the inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    /// The project is being resolved.
    Project,
    /// `requester` requires `package` at `req`.
    Requires {
        requester: Requester,
        package: PackageName,
        req: VersionReq,
    },
    /// `requester` requires `package` at `req`, and no listed version matches;
    /// `listed` is every version the package lists.
    NoMatch {
        requester: Requester,
        package: PackageName,
        req: VersionReq,
        listed: Vec<PublishedVersion>,
    },
}

/// One term of a conclusion: `subject` selected at one of `versions`
/// (`positive`), or not selected at any of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportTerm {
    pub subject: Subject,
    pub positive: bool,
    pub versions: Vec<PublishedVersion>,
}

// ── Version sets and terms ──────────────────────────────────────────────────

/// A set of one package's listed versions, by position in its ascending list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VersionSet {
    words: [u64; WORDS],
    len: u16,
}

impl VersionSet {
    const fn empty(len: u16) -> Self {
        Self {
            words: [0; WORDS],
            len,
        }
    }

    fn from_fn(len: u16, mut member: impl FnMut(usize) -> bool) -> Self {
        let mut set = Self::empty(len);
        let universe = usize::from(len);
        for (word_index, word) in set.words.iter_mut().enumerate() {
            for bit in 0..WORD_BITS {
                let index = word_index * WORD_BITS + bit;
                if index < universe && member(index) {
                    *word |= 1 << bit;
                }
            }
        }
        set
    }

    fn full(len: u16) -> Self {
        Self::from_fn(len, |_| true)
    }

    fn singleton(len: u16, index: u16) -> Self {
        Self::from_fn(len, |i| i == usize::from(index))
    }

    fn contains(&self, index: usize) -> bool {
        index < usize::from(self.len)
            && self
                .words
                .get(index / WORD_BITS)
                .is_some_and(|word| (word >> (index % WORD_BITS)) & 1 == 1)
    }

    fn combine(self, other: Self, op: impl Fn(u64, u64) -> u64) -> Self {
        let mut out = Self::empty(self.len);
        for ((slot, left), right) in out.words.iter_mut().zip(self.words).zip(other.words) {
            *slot = op(left, right);
        }
        out
    }

    fn intersect(self, other: Self) -> Self {
        self.combine(other, |left, right| left & right)
    }

    fn union(self, other: Self) -> Self {
        self.combine(other, |left, right| left | right)
    }

    fn complement(self) -> Self {
        Self::full(self.len).combine(self, |universe, set| universe & !set)
    }

    fn minus(self, other: Self) -> Self {
        self.intersect(other.complement())
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|word| *word == 0)
    }

    fn count(&self) -> u32 {
        self.words.iter().copied().map(u64::count_ones).sum()
    }

    fn indices(&self) -> Vec<usize> {
        (0..usize::from(self.len))
            .filter(|index| self.contains(*index))
            .collect()
    }

    fn highest(&self) -> Option<usize> {
        self.indices().last().copied()
    }
}

/// An interned package; `ROOT` is the project.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PkgId(u16);

const ROOT: PkgId = PkgId(0);

impl PkgId {
    fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// `pkg` selected at a version in `set` (`positive`), or `pkg` not selected at
/// any version in `set` (unselected included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Term {
    pkg: PkgId,
    positive: bool,
    set: VersionSet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TermRelation {
    Satisfied,
    Contradicted,
    Inconclusive,
}

impl Term {
    /// The term every state satisfies: no constraint on `pkg`.
    const fn any(pkg: PkgId) -> Self {
        Self {
            pkg,
            positive: false,
            set: VersionSet::empty(0),
        }
    }

    const fn negate(self) -> Self {
        Self {
            positive: !self.positive,
            ..self
        }
    }

    fn is_empty(&self) -> bool {
        self.positive && self.set.is_empty()
    }

    fn is_vacuous(&self) -> bool {
        !self.positive && self.set.is_empty()
    }

    /// Both terms at once. The vacuous term is the identity, so its universe
    /// width never meets another term's.
    fn intersect(self, other: Self) -> Self {
        if self.is_vacuous() {
            return other;
        }
        if other.is_vacuous() {
            return self;
        }
        let (positive, set) = match (self.positive, other.positive) {
            (true, true) => (true, self.set.intersect(other.set)),
            (true, false) => (true, self.set.minus(other.set)),
            (false, true) => (true, other.set.minus(self.set)),
            (false, false) => (false, self.set.union(other.set)),
        };
        Self {
            pkg: self.pkg,
            positive,
            set,
        }
    }

    /// Whether every state `acc` admits also satisfies `self`.
    fn satisfied_by(self, acc: Self) -> bool {
        acc.intersect(self.negate()).is_empty()
    }

    fn relation(self, acc: Self) -> TermRelation {
        if self.satisfied_by(acc) {
            TermRelation::Satisfied
        } else if acc.intersect(self).is_empty() {
            TermRelation::Contradicted
        } else {
            TermRelation::Inconclusive
        }
    }
}

/// Merge the terms of one incompatibility: one term per package (their
/// intersection), vacuous terms dropped, in package order.
fn normalize(terms: impl IntoIterator<Item = Term>) -> Vec<Term> {
    let mut merged: BTreeMap<PkgId, Term> = BTreeMap::new();
    for term in terms {
        merged
            .entry(term.pkg)
            .and_modify(|held| *held = held.intersect(term))
            .or_insert(term);
    }
    merged
        .into_values()
        .filter(|term| !term.is_vacuous())
        .collect()
}

// ── Incompatibilities ───────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IncompatId(u32);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cause {
    /// The project must be selected.
    Root,
    /// `from` at `version` requires `to` at `req`, and no listed version of
    /// `to` matches.
    NoVersions {
        from: PkgId,
        version: u16,
        to: PkgId,
        req: VersionReq,
    },
    /// `from` at `version` requires `to` at `req`.
    Dependency {
        from: PkgId,
        version: u16,
        to: PkgId,
        req: VersionReq,
    },
    /// Resolved from two earlier incompatibilities.
    Derived(IncompatId, IncompatId),
}

/// Terms that cannot all hold at once.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Incompatibility {
    terms: Vec<Term>,
    cause: Cause,
}

/// Every incompatibility a solve records, charged one unit per stored term.
struct Arena {
    items: Vec<Incompatibility>,
    terms: u32,
    ceiling: NonZeroU32,
}

impl Arena {
    const fn new(ceiling: NonZeroU32) -> Self {
        Self {
            items: Vec::new(),
            terms: 0,
            ceiling,
        }
    }

    fn push(&mut self, incompat: Incompatibility) -> Result<IncompatId, WorkKind> {
        let cost = u32::try_from(incompat.terms.len()).map_err(|_| WorkKind::Terms)?;
        let total = self
            .terms
            .checked_add(cost)
            .filter(|total| *total <= self.ceiling.get())
            .ok_or(WorkKind::Terms)?;
        let id = IncompatId(u32::try_from(self.items.len()).map_err(|_| WorkKind::Terms)?);
        self.terms = total;
        self.items.push(incompat);
        Ok(id)
    }

    fn get(&self, id: IncompatId) -> Option<&Incompatibility> {
        usize::try_from(id.0)
            .ok()
            .and_then(|index| self.items.get(index))
    }
}

/// One interned package: `name` is `None` for the project, whose universe is
/// its single pseudo-version.
struct PkgInfo {
    name: Option<PackageName>,
    versions: Vec<PublishedVersion>,
    len: u16,
}

struct Packages(Vec<PkgInfo>);

impl Packages {
    fn get(&self, pkg: PkgId) -> Option<&PkgInfo> {
        self.0.get(pkg.index())
    }

    fn len_of(&self, pkg: PkgId) -> Option<u16> {
        self.get(pkg).map(|info| info.len)
    }

    fn subject(&self, pkg: PkgId) -> Option<Subject> {
        self.get(pkg)
            .map(|info| info.name.clone().map_or(Subject::Project, Subject::Package))
    }

    fn requester(&self, pkg: PkgId, version: u16) -> Option<Requester> {
        let info = self.get(pkg)?;
        match &info.name {
            None => Some(Requester::Project),
            Some(name) => Some(Requester::Package {
                name: name.clone(),
                version: info.versions.get(usize::from(version))?.clone(),
            }),
        }
    }

    fn name(&self, pkg: PkgId) -> Option<&PackageName> {
        self.get(pkg).and_then(|info| info.name.as_ref())
    }
}

// ── The solver ──────────────────────────────────────────────────────────────

type Outcome<T, E> = Result<T, SolveError<E>>;

/// One entry of the partial solution. A decision has no cause. `acc` is the
/// intersection of every assignment to `pkg` up to and including this one.
struct Assignment {
    pkg: PkgId,
    term: Term,
    level: u32,
    cause: Option<IncompatId>,
    acc: Term,
}

/// How an incompatibility stands against the partial solution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IncRel {
    Satisfied,
    /// Every term but this one is satisfied, and this one is inconclusive.
    Almost(Term),
    Contradicted,
    Inconclusive,
}

/// The dependency incompatibilities of one package version, recorded once.
struct Edges {
    incompats: Vec<IncompatId>,
    targets: Vec<PkgId>,
}

/// The assignment that completes a satisfied incompatibility.
struct Satisfier {
    index: usize,
    term: Term,
    previous_level: u32,
}

struct Solver<'a, C: Catalog> {
    catalog: &'a mut C,
    root: &'a Root,
    budget: SolverBudget,
    packages: Packages,
    ids: BTreeMap<PackageName, PkgId>,
    arena: Arena,
    by_pkg: Vec<Vec<IncompatId>>,
    trail: Vec<Assignment>,
    last: Vec<Option<usize>>,
    level: u32,
    steps: u32,
    current: Subject,
    edges: BTreeMap<(PkgId, u16), Edges>,
}

/// Solve `root`'s requirements against `catalog` within `budget`.
///
/// The chosen version of each package is the one `root.locked` names when it
/// is still allowed, else the highest allowed. A prerelease is chosen only when
/// every requirement on its package matches it.
///
/// # Errors
/// [`SolveError::VersionConflict`] when no choice satisfies every requirement;
/// [`SolveError::WorkExceeded`] past `budget`;
/// [`SolveError::TooManyDependencies`] past [`MAX_DEPENDENCIES`];
/// [`SolveError::DependencyCycle`] when the chosen versions form a cycle;
/// [`SolveError::Catalog`] when the catalog refuses a read.
pub fn solve<C: Catalog>(
    catalog: &mut C,
    root: &Root,
    budget: SolverBudget,
) -> Result<Solved, SolveError<C::Error>> {
    let mut solver = Solver::new(catalog, root, budget);
    let start = solver.record(
        vec![Term {
            pkg: ROOT,
            positive: false,
            set: VersionSet::full(1),
        }],
        Cause::Root,
    )?;
    solver.index(start)?;
    let mut next = Some(ROOT);
    while let Some(pkg) = next {
        solver.propagate(pkg)?;
        next = solver.decide()?;
    }
    solver.finish()
}

impl<'a, C: Catalog> Solver<'a, C> {
    fn new(catalog: &'a mut C, root: &'a Root, budget: SolverBudget) -> Self {
        Self {
            catalog,
            root,
            budget,
            packages: Packages(vec![PkgInfo {
                name: None,
                versions: Vec::new(),
                len: 1,
            }]),
            ids: BTreeMap::new(),
            arena: Arena::new(budget.terms),
            by_pkg: vec![Vec::new()],
            trail: Vec::new(),
            last: vec![None],
            level: 0,
            steps: 0,
            current: Subject::Project,
            edges: BTreeMap::new(),
        }
    }

    fn exceeded(&self, kind: WorkKind) -> SolveError<C::Error> {
        let ceiling = match kind {
            WorkKind::Steps => self.budget.steps,
            WorkKind::Terms => self.budget.terms,
        };
        SolveError::WorkExceeded {
            kind,
            ceiling,
            package: self.current.clone(),
        }
    }

    fn charge_step(&mut self) -> Outcome<(), C::Error> {
        if self.steps >= self.budget.steps.get() {
            return Err(self.exceeded(WorkKind::Steps));
        }
        self.steps += 1;
        Ok(())
    }

    fn record(&mut self, terms: Vec<Term>, cause: Cause) -> Outcome<IncompatId, C::Error> {
        let terms = normalize(terms);
        self.arena
            .push(Incompatibility { terms, cause })
            .map_err(|kind| self.exceeded(kind))
    }

    /// Make `id` visible to propagation on each of its packages.
    fn index(&mut self, id: IncompatId) -> Outcome<(), C::Error> {
        let pkgs: Vec<PkgId> = self
            .arena
            .get(id)
            .ok_or(SolveError::Internal)?
            .terms
            .iter()
            .map(|term| term.pkg)
            .collect();
        for pkg in pkgs {
            self.by_pkg
                .get_mut(pkg.index())
                .ok_or(SolveError::Internal)?
                .push(id);
        }
        Ok(())
    }

    fn intern(&mut self, name: &PackageName) -> Outcome<PkgId, C::Error> {
        if let Some(id) = self.ids.get(name) {
            return Ok(*id);
        }
        if self.ids.len() >= usize::from(MAX_DEPENDENCIES.get()) {
            return Err(SolveError::TooManyDependencies {
                ceiling: MAX_DEPENDENCIES,
                package: name.clone(),
            });
        }
        let Candidates(versions) = self.catalog.candidates(name).map_err(SolveError::Catalog)?;
        let len = u16::try_from(versions.len()).map_err(|_| SolveError::Internal)?;
        let id = PkgId(u16::try_from(self.packages.0.len()).map_err(|_| SolveError::Internal)?);
        self.packages.0.push(PkgInfo {
            name: Some(name.clone()),
            versions,
            len,
        });
        self.by_pkg.push(Vec::new());
        self.last.push(None);
        self.ids.insert(name.clone(), id);
        Ok(id)
    }

    fn accumulated(&self, pkg: PkgId) -> Term {
        self.last
            .get(pkg.index())
            .copied()
            .flatten()
            .and_then(|index| self.trail.get(index))
            .map_or_else(|| Term::any(pkg), |assignment| assignment.acc)
    }

    fn relation(&self, id: IncompatId) -> Outcome<IncRel, C::Error> {
        let incompat = self.arena.get(id).ok_or(SolveError::Internal)?;
        let mut unsatisfied = None;
        for term in &incompat.terms {
            match term.relation(self.accumulated(term.pkg)) {
                TermRelation::Satisfied => {}
                TermRelation::Contradicted => return Ok(IncRel::Contradicted),
                TermRelation::Inconclusive if unsatisfied.is_some() => {
                    return Ok(IncRel::Inconclusive);
                }
                TermRelation::Inconclusive => unsatisfied = Some(*term),
            }
        }
        Ok(unsatisfied.map_or(IncRel::Satisfied, IncRel::Almost))
    }

    fn assign(&mut self, term: Term, cause: Option<IncompatId>) -> Outcome<(), C::Error> {
        let acc = self.accumulated(term.pkg).intersect(term);
        let position = self.trail.len();
        *self
            .last
            .get_mut(term.pkg.index())
            .ok_or(SolveError::Internal)? = Some(position);
        self.trail.push(Assignment {
            pkg: term.pkg,
            term,
            level: self.level,
            cause,
            acc,
        });
        Ok(())
    }

    /// Drop every assignment above `level`.
    fn backtrack(&mut self, level: u32) {
        let keep = self
            .trail
            .iter()
            .position(|assignment| assignment.level > level)
            .unwrap_or(self.trail.len());
        self.trail.truncate(keep);
        self.level = level;
        self.last.fill(None);
        for (position, assignment) in self.trail.iter().enumerate() {
            if let Some(slot) = self.last.get_mut(assignment.pkg.index()) {
                *slot = Some(position);
            }
        }
    }

    fn propagate(&mut self, start: PkgId) -> Outcome<(), C::Error> {
        let mut changed = BTreeSet::from([start]);
        while let Some(pkg) = changed.pop_first() {
            self.charge_step()?;
            let mut position = self.by_pkg.get(pkg.index()).map_or(0, Vec::len);
            while position > 0 {
                position -= 1;
                let id = *self
                    .by_pkg
                    .get(pkg.index())
                    .and_then(|ids| ids.get(position))
                    .ok_or(SolveError::Internal)?;
                match self.relation(id)? {
                    IncRel::Satisfied => {
                        let learned = self.resolve_conflict(id)?;
                        let IncRel::Almost(term) = self.relation(learned)? else {
                            return Err(SolveError::Internal);
                        };
                        self.assign(term.negate(), Some(learned))?;
                        changed.clear();
                        changed.insert(term.pkg);
                        break;
                    }
                    IncRel::Almost(term) => {
                        self.assign(term.negate(), Some(id))?;
                        changed.insert(term.pkg);
                    }
                    IncRel::Contradicted | IncRel::Inconclusive => {}
                }
            }
        }
        Ok(())
    }

    /// Learn from the satisfied `conflict` until the learned incompatibility
    /// can be propagated after a backjump; refuse when it is terminal.
    fn resolve_conflict(&mut self, conflict: IncompatId) -> Outcome<IncompatId, C::Error> {
        let mut current = conflict;
        loop {
            self.charge_step()?;
            let terms = self
                .arena
                .get(current)
                .ok_or(SolveError::Internal)?
                .terms
                .clone();
            if is_terminal(&terms) {
                return Err(build_report(&self.arena, &self.packages, current)
                    .map_or(SolveError::Internal, SolveError::VersionConflict));
            }
            let found = self.satisfier(&terms)?;
            let satisfier = self.trail.get(found.index).ok_or(SolveError::Internal)?;
            let (sat_pkg, sat_term, sat_level, sat_cause) = (
                satisfier.pkg,
                satisfier.term,
                satisfier.level,
                satisfier.cause,
            );
            match sat_cause {
                Some(cause) if found.previous_level >= sat_level => {
                    let cause_terms = self
                        .arena
                        .get(cause)
                        .ok_or(SolveError::Internal)?
                        .terms
                        .clone();
                    let mut prior: Vec<Term> = terms
                        .iter()
                        .chain(&cause_terms)
                        .filter(|term| term.pkg != sat_pkg)
                        .copied()
                        .collect();
                    let difference = sat_term.intersect(found.term.negate());
                    if !difference.is_empty() {
                        prior.push(difference.negate());
                    }
                    current = self.record(prior, Cause::Derived(current, cause))?;
                }
                Some(_) | None => {
                    self.backtrack(found.previous_level);
                    if current != conflict {
                        self.index(current)?;
                    }
                    return Ok(current);
                }
            }
        }
    }

    /// The earliest assignment after which `terms` are all satisfied, the term
    /// it completes, and the decision level the rest were satisfied at.
    fn satisfier(&self, terms: &[Term]) -> Outcome<Satisfier, C::Error> {
        let mut first: Vec<Option<usize>> = vec![None; terms.len()];
        for (index, assignment) in self.trail.iter().enumerate() {
            for (term, slot) in terms.iter().zip(first.iter_mut()) {
                if slot.is_none() && term.pkg == assignment.pkg && term.satisfied_by(assignment.acc)
                {
                    *slot = Some(index);
                }
            }
            if first.iter().all(Option::is_some) {
                break;
            }
        }
        let found: Vec<(usize, Term)> = first
            .into_iter()
            .zip(terms)
            .map(|(slot, term)| slot.map(|index| (index, *term)))
            .collect::<Option<_>>()
            .ok_or(SolveError::Internal)?;
        let (index, term) = found
            .iter()
            .copied()
            .max_by_key(|(index, _)| *index)
            .ok_or(SolveError::Internal)?;
        let satisfier = self.trail.get(index).ok_or(SolveError::Internal)?;
        let mut previous_level = 1;
        for (other, _) in found.iter().filter(|(other, _)| *other != index) {
            let level = self.trail.get(*other).ok_or(SolveError::Internal)?.level;
            previous_level = previous_level.max(level);
        }
        let earlier = self
            .trail
            .iter()
            .take(index)
            .filter(|assignment| assignment.pkg == term.pkg)
            .find(|assignment| term.satisfied_by(assignment.acc.intersect(satisfier.term)));
        if let Some(assignment) = earlier {
            previous_level = previous_level.max(assignment.level);
        }
        Ok(Satisfier {
            index,
            term,
            previous_level,
        })
    }

    /// Decide the undecided package with the fewest allowed versions (ties by
    /// name, the project first); `None` when every required package is decided.
    fn decide(&mut self) -> Outcome<Option<PkgId>, C::Error> {
        self.charge_step()?;
        let decided: BTreeSet<PkgId> = self
            .trail
            .iter()
            .filter(|assignment| assignment.cause.is_none())
            .map(|assignment| assignment.pkg)
            .collect();
        let mut best: Option<(u32, Option<&PackageName>, PkgId, VersionSet)> = None;
        for (position, info) in self.packages.0.iter().enumerate() {
            let pkg = PkgId(u16::try_from(position).map_err(|_| SolveError::Internal)?);
            let acc = self.accumulated(pkg);
            if decided.contains(&pkg) || !acc.positive {
                continue;
            }
            let key = (acc.set.count(), info.name.as_ref());
            if best.is_none_or(|(count, name, _, _)| key < (count, name)) {
                best = Some((key.0, key.1, pkg, acc.set));
            }
        }
        let Some((pkg, allowed)) = best.map(|(_, _, pkg, allowed)| (pkg, allowed)) else {
            return Ok(None);
        };
        let version = self.choose_version(pkg, allowed)?;
        self.current = self.packages.subject(pkg).ok_or(SolveError::Internal)?;
        let edges = self.edges_of(pkg, version)?;
        let len = self.packages.len_of(pkg).ok_or(SolveError::Internal)?;
        self.level = self.level.saturating_add(1);
        self.assign(
            Term {
                pkg,
                positive: true,
                set: VersionSet::singleton(len, version),
            },
            None,
        )?;
        for id in edges {
            if self.relation(id)? == IncRel::Satisfied {
                // The version conflicts with what is already derived: leave it
                // undecided so propagation excludes it.
                self.backtrack(self.level.saturating_sub(1));
                break;
            }
        }
        Ok(Some(pkg))
    }

    fn choose_version(&self, pkg: PkgId, allowed: VersionSet) -> Outcome<u16, C::Error> {
        let info = self.packages.get(pkg).ok_or(SolveError::Internal)?;
        let locked = info
            .name
            .as_ref()
            .and_then(|name| self.root.locked.get(name))
            .and_then(|want| info.versions.iter().position(|version| version == want))
            .filter(|index| allowed.contains(*index));
        let index = locked
            .or_else(|| allowed.highest())
            .ok_or(SolveError::Internal)?;
        u16::try_from(index).map_err(|_| SolveError::Internal)
    }

    /// The dependency incompatibilities of `pkg` at `version`, read from the
    /// catalog and recorded the first time the version is decided.
    fn edges_of(&mut self, pkg: PkgId, version: u16) -> Outcome<Vec<IncompatId>, C::Error> {
        if let Some(edges) = self.edges.get(&(pkg, version)) {
            return Ok(edges.incompats.clone());
        }
        let deps = self.dependencies(pkg, version)?;
        let mut incompats = Vec::with_capacity(deps.len());
        let mut targets = Vec::with_capacity(deps.len());
        for dep in deps {
            let to = self.intern(&dep.name)?;
            let id = self.record_dependency(pkg, version, to, dep.req)?;
            self.index(id)?;
            incompats.push(id);
            targets.push(to);
        }
        self.edges.insert(
            (pkg, version),
            Edges {
                incompats: incompats.clone(),
                targets,
            },
        );
        Ok(incompats)
    }

    /// The requirements `pkg` at `version` declares, sorted and deduplicated so
    /// the catalog's order never steers the solve.
    fn dependencies(&mut self, pkg: PkgId, version: u16) -> Outcome<Vec<Dependency>, C::Error> {
        let info = self.packages.get(pkg).ok_or(SolveError::Internal)?;
        let mut deps = match &info.name {
            None => self.root.requirements.clone(),
            Some(name) => {
                let name = name.clone();
                let listed = info
                    .versions
                    .get(usize::from(version))
                    .ok_or(SolveError::Internal)?
                    .clone();
                self.catalog
                    .deps(&name, &listed)
                    .map_err(SolveError::Catalog)?
            }
        };
        deps.sort_by_cached_key(|dep| (dep.name.clone(), dep.req.to_string()));
        deps.dedup();
        Ok(deps)
    }

    fn record_dependency(
        &mut self,
        from: PkgId,
        version: u16,
        to: PkgId,
        req: VersionReq,
    ) -> Outcome<IncompatId, C::Error> {
        let target = self.packages.get(to).ok_or(SolveError::Internal)?;
        let allowed = VersionSet::from_fn(target.len, |index| {
            target
                .versions
                .get(index)
                .is_some_and(|listed| req.matches(listed.as_semver()))
        });
        let from_len = self.packages.len_of(from).ok_or(SolveError::Internal)?;
        let from_term = Term {
            pkg: from,
            positive: true,
            set: VersionSet::singleton(from_len, version),
        };
        let (terms, cause) = if allowed.is_empty() {
            (
                vec![from_term],
                Cause::NoVersions {
                    from,
                    version,
                    to,
                    req,
                },
            )
        } else {
            (
                vec![
                    from_term,
                    Term {
                        pkg: to,
                        positive: false,
                        set: allowed,
                    },
                ],
                Cause::Dependency {
                    from,
                    version,
                    to,
                    req,
                },
            )
        };
        self.record(terms, cause)
    }

    fn finish(self) -> Outcome<Solved, C::Error> {
        let mut graph: BTreeMap<PackageName, Vec<PackageName>> = BTreeMap::new();
        let mut chosen = BTreeMap::new();
        for assignment in self
            .trail
            .iter()
            .filter(|assignment| assignment.cause.is_none() && assignment.pkg != ROOT)
        {
            let pkg = assignment.pkg;
            let index = assignment.term.set.highest().ok_or(SolveError::Internal)?;
            let version = u16::try_from(index).map_err(|_| SolveError::Internal)?;
            let info = self.packages.get(pkg).ok_or(SolveError::Internal)?;
            let name = info.name.clone().ok_or(SolveError::Internal)?;
            let listed = info.versions.get(index).ok_or(SolveError::Internal)?;
            let edges = self
                .edges
                .get(&(pkg, version))
                .ok_or(SolveError::Internal)?;
            let mut targets = edges
                .targets
                .iter()
                .map(|target| self.packages.name(*target).cloned())
                .collect::<Option<Vec<_>>>()
                .ok_or(SolveError::Internal)?;
            targets.sort();
            targets.dedup();
            graph.insert(name.clone(), targets);
            chosen.insert(name, listed.clone());
        }
        if let Some(path) = find_cycle(&graph) {
            return Err(SolveError::DependencyCycle { path });
        }
        Ok(Solved {
            solution: Solution { chosen },
            used: WorkUsed {
                steps: self.steps,
                terms: self.arena.terms,
            },
        })
    }
}

/// No assignment can be retracted to clear an incompatibility that holds no
/// term, or only the project's.
fn is_terminal(terms: &[Term]) -> bool {
    terms.is_empty() || matches!(terms, [term] if term.pkg == ROOT)
}

/// The first cycle of `graph` in name order, as a path that starts and ends at
/// the same package. Iterative depth-first walk.
pub(crate) fn find_cycle(
    graph: &BTreeMap<PackageName, Vec<PackageName>>,
) -> Option<Vec<PackageName>> {
    let mut done: BTreeSet<&PackageName> = BTreeSet::new();
    for start in graph.keys() {
        if done.contains(start) {
            continue;
        }
        let mut path: Vec<(&PackageName, usize)> = vec![(start, 0)];
        while let Some(top) = path.last_mut() {
            let node: &PackageName = top.0;
            let cursor = top.1;
            top.1 += 1;
            let next = graph.get(node).and_then(|targets| targets.get(cursor));
            match next {
                Some(target) if path.iter().any(|(on_path, _)| *on_path == target) => {
                    let mut cycle: Vec<PackageName> = path
                        .iter()
                        .map(|(on_path, _)| *on_path)
                        .skip_while(|on_path| *on_path != target)
                        .cloned()
                        .collect();
                    cycle.push(target.clone());
                    return Some(cycle);
                }
                Some(target) if !done.contains(target) => path.push((target, 0)),
                Some(_) => {}
                None => {
                    done.insert(node);
                    path.pop();
                }
            }
        }
    }
    None
}

// ── The conflict report ─────────────────────────────────────────────────────

/// Number every derived incompatibility under `root` once, premises first,
/// by an iterative post-order walk.
fn build_report(arena: &Arena, packages: &Packages, root: IncompatId) -> Option<ConflictReport> {
    let mut numbers: BTreeMap<IncompatId, StepNumber> = BTreeMap::new();
    let mut steps: Vec<ReportStep> = Vec::new();
    let mut stack = vec![(root, false)];
    while let Some((id, expanded)) = stack.pop() {
        if numbers.contains_key(&id) {
            continue;
        }
        let incompat = arena.get(id)?;
        let because = match &incompat.cause {
            Cause::Derived(left, right) if expanded => vec![
                reason(arena, packages, &numbers, *left)?,
                reason(arena, packages, &numbers, *right)?,
            ],
            Cause::Derived(left, right) => {
                stack.push((id, true));
                stack.push((*right, false));
                stack.push((*left, false));
                continue;
            }
            // An external incompatibility is a fact, not a step, unless it is
            // itself the refusal.
            Cause::Root | Cause::NoVersions { .. } | Cause::Dependency { .. } if id == root => {
                vec![Reason::Fact(fact(packages, &incompat.cause)?)]
            }
            Cause::Root | Cause::NoVersions { .. } | Cause::Dependency { .. } => continue,
        };
        let number = StepNumber(u32::try_from(steps.len()).ok()?.checked_add(1)?);
        steps.push(ReportStep {
            number,
            because,
            conclusion: conclusion(packages, &incompat.terms)?,
        });
        numbers.insert(id, number);
    }
    let relax = direct_requirements(&steps);
    Some(ConflictReport { steps, relax })
}

fn reason(
    arena: &Arena,
    packages: &Packages,
    numbers: &BTreeMap<IncompatId, StepNumber>,
    id: IncompatId,
) -> Option<Reason> {
    match &arena.get(id)?.cause {
        Cause::Derived(..) => numbers.get(&id).copied().map(Reason::Step),
        cause @ (Cause::Root | Cause::NoVersions { .. } | Cause::Dependency { .. }) => {
            fact(packages, cause).map(Reason::Fact)
        }
    }
}

fn fact(packages: &Packages, cause: &Cause) -> Option<Fact> {
    match cause {
        Cause::Root => Some(Fact::Project),
        Cause::Dependency {
            from,
            version,
            to,
            req,
        } => Some(Fact::Requires {
            requester: packages.requester(*from, *version)?,
            package: packages.name(*to)?.clone(),
            req: req.clone(),
        }),
        Cause::NoVersions {
            from,
            version,
            to,
            req,
        } => Some(Fact::NoMatch {
            requester: packages.requester(*from, *version)?,
            package: packages.name(*to)?.clone(),
            req: req.clone(),
            listed: packages.get(*to)?.versions.clone(),
        }),
        Cause::Derived(..) => None,
    }
}

fn conclusion(packages: &Packages, terms: &[Term]) -> Option<Vec<ReportTerm>> {
    terms
        .iter()
        .map(|term| {
            let info = packages.get(term.pkg)?;
            Some(ReportTerm {
                subject: packages.subject(term.pkg)?,
                positive: term.positive,
                versions: term
                    .set
                    .indices()
                    .into_iter()
                    .filter_map(|index| info.versions.get(index).cloned())
                    .collect(),
            })
        })
        .collect()
}

/// The project's own requirements cited anywhere in `steps`, first citation
/// first, each once.
fn direct_requirements(steps: &[ReportStep]) -> Vec<Dependency> {
    let mut relax: Vec<Dependency> = Vec::new();
    for reason in steps.iter().flat_map(|step| &step.because) {
        let Reason::Fact(
            Fact::Requires {
                requester: Requester::Project,
                package,
                req,
            }
            | Fact::NoMatch {
                requester: Requester::Project,
                package,
                req,
                ..
            },
        ) = reason
        else {
            continue;
        };
        let dep = Dependency {
            name: package.clone(),
            req: req.clone(),
        };
        if !relax.contains(&dep) {
            relax.push(dep);
        }
    }
    relax
}

pub mod render;

#[cfg(test)]
mod tests;
