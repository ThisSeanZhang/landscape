const encoder = new TextEncoder();

export function validUsername(username: string): boolean {
  return (
    username.length > 0 &&
    Array.from(username).length <= 64 &&
    !/[\p{White_Space}\p{Cc}]/u.test(username)
  );
}

// Existing credentials can predate both length limits and complexity rules.
export function passwordError(password: string, isNew: boolean) {
  if (!isNew) return null;
  const bytes = encoder.encode(password).length;
  if (bytes > 256) return "config.password_too_long";
  if (bytes < 8) return "config.password_min_length";
  if (!/[a-z]/.test(password)) return "config.password_need_lowercase";
  if (!/[A-Z]/.test(password)) return "config.password_need_uppercase";
  if (!/[0-9]/.test(password)) return "config.password_need_digit";
  return null;
}
