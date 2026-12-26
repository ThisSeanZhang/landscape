#[derive(Clone, Debug)]
pub struct AuthRuntimeConfig {
    pub admin_user: String,
    pub admin_pass: String,
    pub admin_user_overridden: bool,
    pub admin_pass_overridden: bool,
    pub file_admin_user: Option<String>,
    pub file_admin_pass: Option<String>,
    pub allow_web_init: bool,
}
