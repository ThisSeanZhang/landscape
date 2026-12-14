//! Image reference normalisation/validation and content-digest helpers.

use std::str::FromStr;

use oci_client::Reference;
use oci_spec::image::Digest;

use crate::error::{ContainerError, ContainerResult};

/// Parse `value` only if it is a real content digest (`sha256:<hex>`, ...).
///
/// This deliberately rejects reference-like strings such as
/// `debian:bookworm-slim` (unknown algorithm) and any value that could act as a
/// path component, so digest IDs coming from an API can never traverse paths.
pub(super) fn parse_content_digest(value: &str) -> Option<Digest> {
    let digest = Digest::from_str(value).ok()?;
    digest.algorithm().digest_hexlen().map(|_| digest)
}

pub(super) fn hash_reference(reference: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let digest = Sha256::digest(reference.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Validate a user-supplied image reference (name/tag/digest) without pulling.
///
/// The API layer uses this to reject malformed names synchronously instead of
/// failing inside the background pull task.
pub fn validate_image_reference(reference: &str) -> ContainerResult<()> {
    let normalized = normalise_reference(reference);
    normalized
        .parse::<Reference>()
        .map(|_| ())
        .map_err(|e| ContainerError::Runtime(format!("invalid image reference: {e}")))
}

/// Resolve docker-style short references into fully-qualified ones.
pub fn normalise_reference(input: &str) -> String {
    let input = input.trim();
    let input = input.strip_prefix("docker://").unwrap_or(input).trim();
    let mut reference = if input.contains('/') {
        let mut parts = input.splitn(2, '/');
        let first = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default();
        let looks_like_registry =
            first.contains('.') || first.contains(':') || first == "localhost";
        if looks_like_registry {
            if (first == "docker.io" || first == "index.docker.io") && !rest.contains('/') {
                format!("docker.io/library/{rest}")
            } else {
                input.to_string()
            }
        } else {
            format!("docker.io/{input}")
        }
    } else {
        format!("docker.io/library/{input}")
    };

    let has_digest = reference.contains('@');
    let last = reference.rsplit('/').next().unwrap_or_default();
    if !has_digest && !last.contains(':') {
        reference.push_str(":latest");
    }
    reference
}

#[cfg(test)]
mod tests {
    use super::normalise_reference;

    #[test]
    fn normalises_short_names() {
        assert_eq!(normalise_reference("busybox"), "docker.io/library/busybox:latest");
        assert_eq!(normalise_reference("busybox:1.36"), "docker.io/library/busybox:1.36");
    }

    #[test]
    fn normalises_user_namespace() {
        assert_eq!(normalise_reference("alpine/curl"), "docker.io/alpine/curl:latest");
    }

    #[test]
    fn keeps_explicit_registry_and_digest() {
        assert_eq!(normalise_reference("ghcr.io/foo/bar:tag"), "ghcr.io/foo/bar:tag");
        let digest = "docker.io/library/busybox@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(normalise_reference(digest), digest);
    }

    #[test]
    fn strips_docker_scheme() {
        assert_eq!(normalise_reference("docker://alpine:3.20"), "docker.io/library/alpine:3.20");
        assert_eq!(
            normalise_reference("  docker://alpine:3.20  "),
            "docker.io/library/alpine:3.20"
        );
        assert_eq!(normalise_reference("docker.io/busybox"), "docker.io/library/busybox:latest");
    }
}
