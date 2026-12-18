use thiserror::Error;

/// Type for any possible error, because the traits in this module
/// can be used in with any possible contexts (and error types).
pub type AnyError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Listing of some general re-usable errors
#[derive(Error, Debug, PartialEq)]
pub enum GeneralError {
    #[error("failed to parse/deserialize the data: {0}")]
    ParseError(String),

    #[error("input argument to the function is invalid")]
    InvalidInput,

    #[error("non-specific error: {0}")]
    NonSpecificError(String),
}

/// Convenience type alias for `Result` with [`GeneralError`] as the error type.
pub type Result<T> = core::result::Result<T, GeneralError>;

/// Error returned when a value does not lie in the closed interval `[0.0, 1.0]`.
#[derive(Error, Debug, Clone, Copy, PartialEq)]
#[error("value {0} is not a probability in the closed interval [0.0, 1.0]")]
pub struct ProbabilityError(pub(crate) f64);

impl ProbabilityError {
    /// Returns the rejected value.
    #[must_use]
    pub const fn value(self) -> f64 {
        self.0
    }
}
