use clap::{Args, Subcommand};

#[derive(Args, Debug, Clone)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub action: AuthAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum AuthAction {
    /// Display stored users and the initial generated admin password if still active
    Info,

    /// Reset a user's password (generates a strong random password if --pass/--stdin is omitted)
    ResetPassword {
        /// Target username (defaults to the oldest enabled super admin, or creates "root" if no users exist)
        #[arg(short, long)]
        user: Option<String>,

        /// Explicit new password (deletes any saved initial password file)
        #[arg(short, long, conflicts_with = "stdin")]
        pass: Option<String>,

        /// Read the new password from stdin (one line, trailing newline stripped)
        #[arg(long)]
        stdin: bool,

        /// Reactivate the target if disabled. Without --user, prefer enabled administrators.
        #[arg(long)]
        enable: bool,
    },
}
