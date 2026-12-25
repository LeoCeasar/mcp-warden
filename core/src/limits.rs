//! Hard limits shared by config validation and the executor.

/// Default byte limit for `ssh_exec` and expanded `ssh_run` commands.
pub const DEFAULT_SSH_COMMAND_BYTES: usize = 1024;

/// Upper bound for an SSH preset's `max_command_bytes`.
pub const MAX_SSH_COMMAND_BYTES: usize = 64 * 1024;

/// `ssh_exec` stdout and stderr, each, in bytes. Output beyond it is not
/// read: the call ends and says so. A preset's or command's
/// `max_output_bytes` can only lower it.
pub const MAX_SSH_OUTPUT_BYTES: usize = 1024 * 1024;

/// `ssh_run` parameters.
pub const MAX_SSH_RUN_PARAMS: usize = 16;

/// Each `ssh_run` parameter value, in bytes.
pub const MAX_SSH_RUN_PARAM_BYTES: usize = 256;
