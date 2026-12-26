export default {
  auth_method: "Signed in with",
  auth_local: "Local account",
  auth_local_short: "Local",
  auth_temporary: "Temporary credentials",
  auth_temporary_short: "Temporary",
  session_load_failed:
    "Could not verify the sign-in method. Retry before changing a password.",
  retry_session: "Retry sign-in check",
  password_change_required:
    "Change your password before opening the console. Then sign in again with the new password.",
  temporary_recovery:
    "If you used --pass or LANDSCAPE_ADMIN_PASS on the first start after upgrading from a legacy version, Landscape saved the username and password in effect then as local credentials. Later temporary passwords do not change the local password. If you forget it, restart with a new temporary password and reset it here.",
  temporary_notice:
    "Signed in with temporary credentials. You can reset a local password now. To use it, remove --pass or LANDSCAPE_ADMIN_PASS and restart Landscape.",
  no_local_admin:
    "No active local administrator is available. Remove --pass or LANDSCAPE_ADMIN_PASS and restart Landscape to complete initial setup.",
  local_admin: "Local administrator",
  choose_local_admin: "Select a local administrator",
  unmask_admins:
    "Turn off Privacy Mode to identify and select a local administrator.",
  temporary_password: "Temporary password",
  temporary_password_placeholder: "Enter the current temporary password",
  password_same_as_temporary:
    "Choose a password different from the temporary password.",
  reset_local_password: "Reset local password",
  local_reset_success:
    "Local password reset for {username}. This temporary session stays active.",
  password_title: "Change Password",
  current_password: "Current Password",
  current_password_placeholder: "Enter current password",
  new_password: "New Password",
  new_password_placeholder: "8–256 UTF-8 bytes, including A–Z, a–z and 0–9",
  confirm_password: "Confirm New Password",
  confirm_password_placeholder: "Re-enter new password",
  change_password: "Change Password",
  password_change_success:
    "Password changed successfully. Please log in again.",

  auth_status_failed:
    "Could not check whether administrator setup is required. Check your connection and retry.",
  auth_request_failed:
    "No response from the server. Check your connection and retry.",
  init_admin_title: "Initial Administrator Setup",
  init_admin_desc: "Create the initial administrator account for this router.",
  init_admin_submit: "Create Administrator",
  nickname: "Display Name",
  nickname_placeholder: "Display name shown in UI (default: Administrator)",
  username_placeholder: "Login username (e.g. root)",
  username_required:
    "Use 1–64 characters without whitespace or control characters",
  confirm_password_short: "Confirm Password",

  password_mismatch: "New passwords do not match",
  password_same_as_old: "New password cannot be the same as current password",
  password_min_length: "Password must be at least 8 UTF-8 bytes",
  password_too_long: "Password must be at most 256 UTF-8 bytes",
  password_need_lowercase: "Password must contain a lowercase letter (a–z)",
  password_need_uppercase: "Password must contain an uppercase letter (A–Z)",
  password_need_digit: "Password must contain a digit (0–9)",
  current_password_required: "Please enter current password",
};
