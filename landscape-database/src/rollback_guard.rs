use landscape_common::database::error::DbError;
use sea_orm::DatabaseConnection;

/// Domain-level safety check executed before rolling back migrations.
#[async_trait::async_trait]
pub(crate) trait PreRollbackGuard: Sync {
    async fn check(
        &self,
        db: &DatabaseConnection,
        pending_migrations: &[String],
    ) -> Result<(), DbError>;
}

const PRE_ROLLBACK_GUARDS: &[&dyn PreRollbackGuard] =
    &[&crate::iface::rollback::IfaceRollbackGuard];

/// Runs all registered pre-rollback guards for `pending_migrations`.
pub(crate) async fn pre_rollback_guard(
    db: &DatabaseConnection,
    pending_migrations: &[String],
) -> Result<(), DbError> {
    run_pre_rollback_guards(db, pending_migrations, PRE_ROLLBACK_GUARDS).await
}

async fn run_pre_rollback_guards(
    db: &DatabaseConnection,
    pending_migrations: &[String],
    guards: &[&dyn PreRollbackGuard],
) -> Result<(), DbError> {
    for guard in guards {
        guard.check(db, pending_migrations).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use migration::sea_orm::ConnectOptions;
    use sea_orm::Database;

    use super::*;

    struct CountingGuard {
        calls: AtomicUsize,
        fail_on: Option<&'static str>,
    }

    #[async_trait::async_trait]
    impl PreRollbackGuard for CountingGuard {
        async fn check(
            &self,
            _db: &DatabaseConnection,
            pending_migrations: &[String],
        ) -> Result<(), DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(target) = self.fail_on
                && pending_migrations.iter().any(|name| name == target)
            {
                return Err(DbError::Internal(format!("blocked rollback of {target}")));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn run_pre_rollback_guards_invokes_all_and_short_circuits_on_error() {
        let mut opt: ConnectOptions = "sqlite::memory:".into();
        opt.max_connections(1);
        let db = Database::connect(opt).await.unwrap();

        let first = CountingGuard { calls: AtomicUsize::new(0), fail_on: None };
        let blocker = CountingGuard {
            calls: AtomicUsize::new(0),
            fail_on: Some("m_target"),
        };
        let trailing = CountingGuard { calls: AtomicUsize::new(0), fail_on: None };
        let guards: &[&dyn PreRollbackGuard] = &[&first, &blocker, &trailing];

        let safe_pending = vec!["m_other".to_string()];
        run_pre_rollback_guards(&db, &safe_pending, guards).await.unwrap();
        assert_eq!(first.calls.load(Ordering::SeqCst), 1);
        assert_eq!(blocker.calls.load(Ordering::SeqCst), 1);
        assert_eq!(trailing.calls.load(Ordering::SeqCst), 1);

        let blocked_pending = vec!["m_target".to_string()];
        let err = run_pre_rollback_guards(&db, &blocked_pending, guards).await.unwrap_err();
        assert!(err.to_string().contains("m_target"));
        assert_eq!(first.calls.load(Ordering::SeqCst), 2);
        assert_eq!(blocker.calls.load(Ordering::SeqCst), 2);
        assert_eq!(trailing.calls.load(Ordering::SeqCst), 1);
    }
}
