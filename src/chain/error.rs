use crate::git::{GitOid, StoreError, StoreErrorKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    /// A digest that is stated is not the computed one.
    Mismatch,
    /// Git gave two answers for one ID.
    SeenTwice,
    /// Something is not as it has to be in Git or in a stamp.
    Malformed,
    /// An object is missing.
    Missing,
    /// It is known why: this is a shallow clone.
    Shallow,
    NotACommit,
    /// Git or the system failed.
    Failed,
}

#[derive(Clone, Debug)]
pub struct ChainError {
    pub kind: ChainErrorKind,
    pub message: String,
    /// With [`ChainErrorKind::Mismatch`], the commit that has the wrong stamp or not the stated digest, and with
    /// [`ChainErrorKind::SeenTwice`] the object.
    pub object: Option<GitOid>,
}

impl ChainError {
    pub(crate) fn new(kind: ChainErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), object: None }
    }

    pub(crate) fn mismatch(commit: GitOid, message: impl Into<String>) -> Self {
        Self { object: Some(commit), ..Self::new(ChainErrorKind::Mismatch, message) }
    }

    pub(crate) fn seen_twice(object: GitOid, message: impl Into<String>) -> Self {
        Self { object: Some(object), ..Self::new(ChainErrorKind::SeenTwice, message) }
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::new(ChainErrorKind::Malformed, message)
    }

    pub(crate) fn failed(message: impl Into<String>) -> Self {
        Self::new(ChainErrorKind::Failed, message)
    }

    /// A digest cannot be computed, because the history before this commit is not here.
    pub(crate) fn shallow(at: &GitOid) -> Self {
        Self::new(ChainErrorKind::Shallow, format!("the history before commit {} is missing (shallow clone); `git fetch --unshallow` gets it", at.to_hex()))
    }

    /// Whether only something is missing that is there in a full clone.
    pub fn is_incomplete(&self) -> bool {
        matches!(self.kind, ChainErrorKind::Missing | ChainErrorKind::Shallow)
    }
}

impl From<StoreError> for ChainError {
    fn from(e: StoreError) -> Self {
        let kind = match e.kind {
            StoreErrorKind::Twice(oid) => return Self::seen_twice(oid, e.message),
            StoreErrorKind::Missing => ChainErrorKind::Missing,
            StoreErrorKind::Ended | StoreErrorKind::Failed => ChainErrorKind::Failed,
        };
        Self::new(kind, e.message)
    }
}
