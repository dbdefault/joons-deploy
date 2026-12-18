use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeployError {
    #[error("input error: {0}")]
    Input(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("pin mismatch: {0}")]
    PinMismatch(String),

    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),

    #[error("archive validation failed: {0}")]
    ArchiveInvalid(String),

    #[error("platform mismatch: {0}")]
    PlatformMismatch(String),

    #[error("bootstrap required: {0}")]
    BootstrapRequired(String),

    #[error("SSH authentication failed: {0}")]
    SshAuthFailed(String),

    #[error("SSH host key verification failed: {0}")]
    SshHostKeyFailed(String),

    #[error("privilege error: {0}")]
    PrivilegeError(String),

    #[error("target unreachable: {0}")]
    PendingUnreachable(String),

    #[error("target busy or locked: {0}")]
    TargetLocked(String),

    #[error("target configuration changed after plan approval: {0}")]
    TargetChanged(String),

    #[error("plan expired: {0}")]
    PlanExpired(String),

    #[error("plan modified or confirmation digest mismatch: {0}")]
    PlanModified(String),

    #[error("plan already executed: {0}")]
    PlanReplayed(String),

    #[error("stale target state: {0}")]
    StaleTargetState(String),

    #[error("unsupported consumer: {0}")]
    UnsupportedConsumer(String),

    #[error("release verify failed: {0}")]
    ReleaseVerifyFailed(String),

    #[error("release apply failed: {0}")]
    ReleaseApplyFailed(String),

    #[error("live probe failed: {0}")]
    ProbeFailed(String),

    #[error("rollback failed: {0}")]
    RollbackFailed(String),

    #[error("disconnected after activation: {0}")]
    DisconnectAfterSwitch(String),

    #[error("external tool failed: {0}")]
    ExternalTool(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl DeployError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Input(_) => "INPUT_ERROR",
            Self::Config(_) => "CONFIG_ERROR",
            Self::PinMismatch(_) => "PIN_MISMATCH",
            Self::SignatureInvalid(_) => "SIGNATURE_INVALID",
            Self::ArchiveInvalid(_) => "ARCHIVE_INVALID",
            Self::PlatformMismatch(_) => "PLATFORM_MISMATCH",
            Self::BootstrapRequired(_) => "BOOTSTRAP_REQUIRED",
            Self::SshAuthFailed(_) => "SSH_AUTH_FAILED",
            Self::SshHostKeyFailed(_) => "SSH_HOST_KEY_FAILED",
            Self::PrivilegeError(_) => "PRIVILEGE_ERROR",
            Self::PendingUnreachable(_) => "PENDING_UNREACHABLE",
            Self::TargetLocked(_) => "TARGET_LOCKED",
            Self::TargetChanged(_) => "TARGET_CHANGED",
            Self::PlanExpired(_) => "PLAN_EXPIRED",
            Self::PlanModified(_) => "PLAN_MODIFIED",
            Self::PlanReplayed(_) => "PLAN_REPLAYED",
            Self::StaleTargetState(_) => "STALE_TARGET_STATE",
            Self::UnsupportedConsumer(_) => "UNSUPPORTED_CONSUMER",
            Self::ReleaseVerifyFailed(_) => "RELEASE_VERIFY_FAILED",
            Self::ReleaseApplyFailed(_) => "RELEASE_APPLY_FAILED",
            Self::ProbeFailed(_) => "PROBE_FAILED",
            Self::RollbackFailed(_) => "ROLLBACK_FAILED",
            Self::DisconnectAfterSwitch(_) => "DISCONNECT_AFTER_SWITCH",
            Self::ExternalTool(_) => "EXTERNAL_TOOL_FAILED",
            Self::Io(_) => "IO_ERROR",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Input(_) | Self::Config(_) => 2,
            Self::PendingUnreachable(_) => 3,
            _ => 1,
        }
    }
}

pub type DeployResult<T> = Result<T, DeployError>;
