//! Typed failure classification: what kind of finding an error is decides its exit code
//! and the first line it is printed under, never its message text.
//!
//! Disagreements where git-bolt holds one byte string against one record or statement exit 2
//! and never claim proof. Only [`crate::evidence`] can construct `FailureKind::CollisionProof`
//! (exit 4), via its private [`ProofWitness`] token.

use crate::chain::{ChainError, ChainErrorKind};
use crate::evidence::ProofWitness;
use crate::git::{GitOid, StoreError};
use std::fmt;

/// What to do next. Whoever reads an error does not have our documents at hand.
pub const AFTER_AN_ALARM: &str = "https://github.com/servil-software-factory/git-bolt/blob/main/SECURITY.md#after-an-alarm";

/// What kind of finding a failure is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// A usage error, a policy not met, or a defense that is missing. Exit 1.
    PolicyOrInvalid,
    /// A digest stated in a commit header, a tag or a pin, against the bytes. Exit 2.
    StatedDigest,
    /// The digest or kind the Notebook recorded for a Git ID, against the bytes. Exit 2.
    NotebookRecord,
    /// One Git ID read in one run as two different objects, neither kept. Exit 2.
    SeenTwice,
    /// Two distinct objects hashed by Git in this run to one Git ID. Exit 4.
    CollisionProof(ProofWitness),
    /// One of git-bolt's own files is damaged, or cannot be read or written. Exit 3.
    OwnFiles,
}

impl FailureKind {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::PolicyOrInvalid => 1,
            Self::StatedDigest | Self::NotebookRecord | Self::SeenTwice => 2,
            Self::OwnFiles => 3,
            Self::CollisionProof(_) => 4,
        }
    }

    /// The line a finding of this kind is printed under, and what stands below its details: what can be
    /// behind it, and that this alone does not show which.
    pub const fn words(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::PolicyOrInvalid => None,
            Self::StatedDigest => Some((
                "A STATED DIGEST AND THESE BYTES DISAGREE",
                "This can be a mistake, like a tag that was moved, or damaged data, or an attack. The digests alone do not show which.",
            )),
            Self::NotebookRecord => Some((
                "YOUR NOTEBOOK AND THESE BYTES DISAGREE",
                "This can be damage to the Notebook or to the object, or another object under the same Git ID. This alone does not show which.",
            )),
            Self::SeenTwice => Some((
                "ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN",
                "This can be a repository that changes at this moment, a disk or a memory that fails, or another object under the same Git ID. This alone does not show which.",
            )),
            Self::CollisionProof(_) => Some((
                "PROOF OF A HASH COLLISION",
                "Git hashed two distinct objects to the same Git ID in this run. Verify independently with the commands above.",
            )),
            Self::OwnFiles => Some((
                "ONE OF GIT-BOLT'S OWN FILES IS DAMAGED, OR CANNOT BE READ OR WRITTEN",
                "This says nothing about the files and commits in your repository. If it is the Notebook, `git bolt verify` puts it aside and begins a new one.",
            )),
        }
    }

    /// Of two findings in one run, the one to report first: a proved collision, then one ID
    /// read as two objects, the Notebook's record against the bytes, a stated digest against
    /// the bytes, a damaged file, and last a policy error.
    const fn rank(self) -> u8 {
        match self {
            Self::PolicyOrInvalid => 0,
            Self::OwnFiles => 1,
            Self::StatedDigest => 2,
            Self::NotebookRecord => 3,
            Self::SeenTwice => 4,
            Self::CollisionProof(_) => 5,
        }
    }
}

/// Failure value carrying both its kind and its details.
///
/// Fields are private so that a `CollisionProof` cannot have its verified details overwritten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoltError {
    kind: FailureKind,
    message: String,
    /// The objects of which something else was recorded or stated, so that their bytes can be saved.
    objects: Vec<GitOid>,
}

impl BoltError {
    pub(crate) fn of(kind: FailureKind, msg: impl Into<String>) -> Self {
        Self { kind, message: msg.into(), objects: Vec::new() }
    }

    pub const fn kind(&self) -> FailureKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn about(mut self, object: impl IntoIterator<Item = GitOid>) -> Self {
        self.objects.extend(object);
        self
    }

    pub fn objects(&self) -> &[GitOid] {
        &self.objects
    }

    /// The same without the objects: these were seen to.
    pub(crate) fn settled(self) -> Self {
        Self { objects: Vec::new(), ..self }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::PolicyOrInvalid, msg)
    }

    pub fn stated_digest(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::StatedDigest, msg)
    }

    pub fn notebook_record(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::NotebookRecord, msg)
    }

    pub fn seen_twice(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::SeenTwice, msg)
    }

    /// All findings of one run as one error, if there are any: the gravest kind, its details first, then
    /// each other finding on a line that names its own kind, so that no detail stands under a first line
    /// that is not its own. One bad commit can be behind any number of refs, so only the first findings
    /// are shown, and only their first objects kept.
    pub fn all(mut found: Vec<Self>) -> Result<(), Self> {
        const MAX_SHOWN: usize = 20;
        const MAX_OBJECTS: usize = 8;
        found.sort_by(|a, b| b.kind.rank().cmp(&a.kind.rank()).then_with(|| a.message.cmp(&b.message)));
        found.dedup();
        let Some(kind) = found.first().map(|gravest| gravest.kind) else { return Ok(()) };
        let more = found.len().saturating_sub(MAX_SHOWN);
        found.truncate(MAX_SHOWN);
        let mut objects: Vec<GitOid> = Vec::new();
        for object in found.iter().flat_map(|e| &e.objects) {
            if objects.len() < MAX_OBJECTS && !objects.contains(object) {
                objects.push(*object);
            }
        }
        let mut lines: Vec<String> = found
            .into_iter()
            .map(|e| match e.kind.words() {
                _ if e.kind == kind => e.message,
                // All of its lines are set off, so that none stands under a first line that is not its own.
                Some((first, _)) => format!("also, {first}: {}", e.message.replace('\n', "\n  ")),
                None => format!("also: {}", e.message.replace('\n', "\n  ")),
            })
            .collect();
        if more > 0 {
            lines.push(format!("... and {more} more"));
        }
        Err(Self::of(kind, lines.join("\n")).about(objects))
    }

    pub fn own_files(msg: impl Into<String>) -> Self {
        Self::of(FailureKind::OwnFiles, msg)
    }

    /// A record or a stated digest disagrees (exit 2), as against policy and damage.
    pub const fn is_disagreement(&self) -> bool {
        self.kind.exit_code() == 2
    }

    /// True only when `evidence::prove` verified two distinct objects hashing to one Git ID (exit 4).
    pub const fn is_proof(&self) -> bool {
        matches!(self.kind, FailureKind::CollisionProof(_))
    }

    pub fn prefix(mut self, label: impl fmt::Display) -> Self {
        self.message = format!("{label}: {}", self.message);
        self
    }

    pub fn with_note(mut self, note: impl fmt::Display) -> Self {
        self.message = format!("{}\n{note}", self.message);
        self
    }

    pub const fn exit_code(&self) -> u8 {
        self.kind.exit_code()
    }

    /// The whole report: the kind's first line, the details, what can be behind it, and what to do now.
    pub fn report(&self) -> String {
        let Some((first, why)) = self.kind.words() else { return self.message.clone() };
        let next = if self.kind == FailureKind::OwnFiles { String::new() } else { format!("\nWhat to do now: {AFTER_AN_ALARM}") };
        format!("{first}\n{}\n{why}{next}", self.message)
    }
}

impl fmt::Display for BoltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<ChainError> for BoltError {
    fn from(e: ChainError) -> Self {
        match e.kind {
            ChainErrorKind::Mismatch => Self::stated_digest(e.message).about(e.object),
            ChainErrorKind::SeenTwice => Self::seen_twice(e.message).about(e.object),
            _ => Self::policy(e.message),
        }
    }
}

impl From<StoreError> for BoltError {
    fn from(e: StoreError) -> Self {
        ChainError::from(e).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each kind has its exit code and its first line, and the kinds that share exit 2
    /// are told apart by their first lines. No kind here is proof of a hash collision, so
    /// none uses exit 4 or that word.
    #[test]
    fn each_kind_has_its_exit_code_and_first_line() {
        use FailureKind::*;
        let table = [
            (PolicyOrInvalid, 1, None),
            (StatedDigest, 2, Some("A STATED DIGEST AND THESE BYTES DISAGREE")),
            (NotebookRecord, 2, Some("YOUR NOTEBOOK AND THESE BYTES DISAGREE")),
            (SeenTwice, 2, Some("ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN")),
            (OwnFiles, 3, Some("ONE OF GIT-BOLT'S OWN FILES IS DAMAGED, OR CANNOT BE READ OR WRITTEN")),
        ];
        let mut firsts = std::collections::BTreeSet::new();
        for (kind, code, first) in table {
            assert_eq!(kind.exit_code(), code, "{kind:?}");
            assert_eq!(kind.words().map(|w| w.0), first, "{kind:?}");
            let report = BoltError::of(kind, "the details").report();
            match kind.words() {
                None => assert_eq!(report, "the details"),
                Some((first, why)) => {
                    let next = if kind == OwnFiles { String::new() } else { format!("\nWhat to do now: {AFTER_AN_ALARM}") };
                    assert_eq!(report, format!("{first}\nthe details\n{why}{next}"));
                    assert!(firsts.insert(first), "{first} names two kinds");
                    assert!(why.ends_with("alone does not show which.") || why.ends_with("alone do not show which.") || kind == OwnFiles, "{kind:?}: {why}");
                    assert!(!format!("{first} {why}").to_lowercase().contains("collision"), "{kind:?}");
                }
            }
        }
        // Of two findings in one run the graver is reported, whichever came first: the
        // kinds stand in one order, and every pair of them is tried both ways round.
        let order = [PolicyOrInvalid, OwnFiles, StatedDigest, NotebookRecord, SeenTwice];
        for (i, lesser) in order.into_iter().enumerate() {
            for graver in &order[i..] {
                let joined = |x: FailureKind, y: FailureKind| BoltError::all(vec![BoltError::of(x, "x"), BoltError::of(y, "y")]).unwrap_err().kind;
                assert_eq!((joined(lesser, *graver), joined(*graver, lesser)), (*graver, *graver), "{lesser:?} and {graver:?}");
            }
        }
        // Joined, each detail stands under its own kind's line: the gravest kind's first.
        let joined = BoltError::all(vec![
            BoltError::policy("p"),
            BoltError::own_files("o"),
            BoltError::notebook_record("n2"),
            BoltError::notebook_record("n1"),
            BoltError::notebook_record("n1"),
            BoltError::stated_digest("s\nobject 1: forged"),
        ])
        .unwrap_err();
        assert_eq!(joined.kind(), NotebookRecord);
        assert_eq!(
            joined.message(),
            "n1\nn2\nalso, A STATED DIGEST AND THESE BYTES DISAGREE: s\n  object 1: forged\nalso, ONE OF GIT-BOLT'S OWN FILES IS DAMAGED, OR CANNOT BE READ OR WRITTEN: o\nalso: p"
        );
    }

    #[test]
    fn of_many_findings_the_first_are_shown_and_the_rest_counted() {
        assert_eq!(BoltError::all(Vec::new()), Ok(()));
        let about = |n: u8| BoltError::policy(format!("{n:02}")).about([GitOid::Sha1([n; 20])]);
        let joined = BoltError::all((0..25).map(about).collect()).unwrap_err();
        let lines: Vec<&str> = joined.message().lines().collect();
        assert_eq!((lines.len(), lines[0], lines[19], lines[20]), (21, "00", "19", "... and 5 more"));
        assert_eq!(joined.objects(), (0..8).map(|n| GitOid::Sha1([n; 20])).collect::<Vec<_>>());
        let same = ["one", "other"].map(|text| BoltError::policy(text).about([GitOid::Sha1([1; 20])]));
        assert_eq!(BoltError::all(same.into()).unwrap_err().objects().len(), 1);
    }
}
