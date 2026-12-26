use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use landscape_common::{
    concurrency::{spawn_task, task_label},
    database::controller::ConfigStoreController,
    database::error::DbError,
    database::store::Change,
    domain::flow::ip_mark::IpConfig,
    domain::geo::GeoFileCacheKey,
    domain::wan::firewall::blacklist::{FirewallBlacklistConfig, FirewallBlacklistSource},
    domain::wan::firewall::dataplane::{FirewallDataplane, valid_blacklist_prefix},
    event::dns::DstIpEvent,
};
use landscape_database::{
    firewall_blacklist::repository::FirewallBlacklistRepository,
    provider::LandscapeDBServiceProvider,
};
use tokio::sync::{Mutex, Notify, broadcast};
use uuid::Uuid;

use super::{observe_geo_changes, request_on_failure};
use crate::geo::ip_service::{GeoIpReader, GeoIpService};

#[derive(Default)]
struct PublishedBlacklist {
    by_rule: HashMap<Uuid, Vec<IpConfig>>,
    // A failed map batch may have inserted or deleted only some of these keys.
    unconfirmed: HashSet<IpConfig>,
}

#[derive(Clone)]
pub struct FirewallBlacklistService {
    store: FirewallBlacklistRepository,
    published: Arc<Mutex<PublishedBlacklist>>,
    resync: Arc<Notify>,
    geo_ip: GeoIpReader,
    dataplane: Arc<dyn FirewallDataplane>,
}

impl FirewallBlacklistService {
    pub async fn new(
        store: LandscapeDBServiceProvider,
        geo_ip_service: GeoIpService,
        receiver: broadcast::Receiver<DstIpEvent>,
        dataplane: Arc<dyn FirewallDataplane>,
    ) -> Self {
        let store = store.firewall_blacklist_store();
        let service = Self {
            store,
            geo_ip: geo_ip_service.reader(),
            dataplane,
            published: Arc::default(),
            resync: Arc::default(),
        };
        service.refresh_all().await;

        let this = service.clone();
        let observer = task_label::task::FIREWALL_BLACKLIST_OBSERVER;
        spawn_task(observer, async move {
            observe_geo_changes(receiver, observer, &this.resync, |keys| {
                this.refresh_blacklist(keys)
            })
            .await;
        });
        service
    }

    async fn refresh_all(&self) {
        request_on_failure(
            task_label::task::FIREWALL_BLACKLIST_OBSERVER,
            &self.resync,
            self.refresh_blacklist(None).await,
        );
    }

    async fn refresh_blacklist(
        &self,
        changed_keys: Option<HashSet<GeoFileCacheKey>>,
    ) -> Result<(), DbError> {
        // Serialize reads and publication with config edits. Old GeoIP contents
        // cannot be recovered by resolving the old config against today's cache.
        let mut published = self.published.lock().await;
        let mut configs = self.list().await?;
        let full = changed_keys.is_none() || !published.unconfirmed.is_empty();
        if !full && let Some(keys) = changed_keys {
            configs = affected_blacklist_configs(configs, &keys);
            if configs.is_empty() {
                return Ok(());
            }
        }

        let mut updates = HashMap::new();
        for config in configs.into_iter().filter(|config| config.enable) {
            let mut ips = vec![];
            for source in config.source {
                match source {
                    FirewallBlacklistSource::Config(ip) => ips.push(ip),
                    FirewallBlacklistSource::GeoKey(key) => {
                        self.geo_ip.extend_geo_key_ips(&key, &mut ips).await?;
                    }
                }
            }
            // Validate direct and GeoIP sources before recording any kernel keys.
            // LPM keys ignore host bits, so aliases must share one owner set.
            ips.retain_mut(|ip| {
                if !valid_blacklist_prefix(ip) {
                    return false;
                }
                let Ok(network) = cidr::IpInet::new(ip.ip, ip.prefix as u8) else { return false };
                ip.ip = network.first_address();
                true
            });
            updates.insert(config.id, ips);
        }
        let new_ips: HashSet<_> = updates.values().flatten().cloned().collect();
        let mut removed: HashSet<_> = published.unconfirmed.difference(&new_ips).cloned().collect();
        for (id, ips) in &published.by_rule {
            if full || updates.contains_key(id) {
                removed.extend(ips.iter().filter(|ip| !new_ips.contains(*ip)).cloned());
            }
        }
        if !full && !removed.is_empty() {
            // An unchanged rule can still own a prefix the updated rule lost.
            for (id, ips) in &published.by_rule {
                if !updates.contains_key(id) {
                    for ip in ips {
                        removed.remove(ip);
                    }
                }
            }
        }
        let result = self.dataplane.try_sync_blacklist(
            new_ips.iter().cloned().collect(),
            removed.iter().cloned().collect(),
        );
        published.unconfirmed.clear();
        if let Err(error) = &result {
            // Reconcile every attempted key in a failed family on the next full
            // read. The other map already reflects its latest rule ownership.
            published
                .unconfirmed
                .extend(new_ips.into_iter().chain(removed).filter(|ip| error.affects(ip)));
            for ips in updates.values_mut() {
                ips.retain(|ip| !error.affects(ip));
            }
        }
        if full {
            published.by_rule = updates;
        } else {
            published.by_rule.extend(updates);
        }
        result.map_err(|error| DbError::Internal(error.to_string()))
    }
}

#[async_trait::async_trait]
impl ConfigStoreController for FirewallBlacklistService {
    type Id = Uuid;
    type Config = FirewallBlacklistConfig;
    type Store = FirewallBlacklistRepository;

    fn get_store(&self) -> &Self::Store {
        &self.store
    }

    fn not_found(id: Self::Id) -> landscape_common::database::ServiceConfigError {
        landscape_common::domain::wan::firewall::FirewallError::BlacklistNotFound(id).into()
    }

    async fn notify_changed(&self, _changes: Vec<Change<Self::Config>>) {
        self.refresh_all().await;
    }

    async fn notify_deleted(&self, _old: Self::Config) {
        self.refresh_all().await;
    }
}

fn affected_blacklist_configs(
    configs: Vec<FirewallBlacklistConfig>,
    changed_keys: &HashSet<GeoFileCacheKey>,
) -> Vec<FirewallBlacklistConfig> {
    configs
        .into_iter()
        .filter(|config| {
            config.enable
                && config.source.iter().any(|source| match source {
                    FirewallBlacklistSource::GeoKey(key) => {
                        changed_keys.iter().any(|changed| key.matches_file_cache_key(changed))
                    }
                    FirewallBlacklistSource::Config(_) => false,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};

    use landscape_common::{
        domain::flow::IpConfig,
        domain::geo::{GeoConfigKey, GeoFileCacheKey},
        domain::wan::firewall::dataplane::BlacklistSyncError,
    };
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::{
        FirewallBlacklistConfig, FirewallBlacklistSource, FirewallDataplane,
        affected_blacklist_configs,
    };

    fn geo_key(key: &str) -> GeoConfigKey {
        GeoConfigKey {
            name: "geoip".to_string(),
            key: key.to_string(),
            inverse: false,
            attribute_key: None,
        }
    }

    fn config(enable: bool, source: Vec<FirewallBlacklistSource>) -> FirewallBlacklistConfig {
        FirewallBlacklistConfig {
            id: Uuid::new_v4(),
            name: None,
            enable,
            source,
            remark: String::new(),
            update_at: 0.0,
        }
    }

    struct Firewall {
        fail: AtomicBool,
        calls: mpsc::UnboundedSender<(HashSet<IpConfig>, Vec<IpConfig>)>,
    }
    impl FirewallDataplane for Firewall {
        fn sync_blacklist(&self, new: Vec<IpConfig>, old: Vec<IpConfig>) {
            self.calls.send((new.into_iter().collect(), old)).unwrap();
        }

        fn try_sync_blacklist(
            &self,
            new: Vec<IpConfig>,
            old: Vec<IpConfig>,
        ) -> Result<(), BlacklistSyncError> {
            self.sync_blacklist(new, old);
            if self.fail.swap(false, Ordering::Relaxed) {
                return Err(BlacklistSyncError::Ipv4("injected map update failure".into()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn invalid_prefixes_never_poison_failed_batches_or_subsequent_deletes() {
        use super::*;
        use landscape_common::database::store::ConfigStore;

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let (calls, mut batches) = mpsc::unbounded_channel();
        let firewall = Arc::new(Firewall { fail: AtomicBool::new(true), calls });
        let service = FirewallBlacklistService {
            store: db.firewall_blacklist_store(),
            geo_ip: GeoIpService::new_for_test(db).await.reader(),
            published: Arc::default(),
            resync: Arc::default(),
            dataplane: firewall.clone(),
        };
        let v4 = IpConfig { ip: "192.0.2.1".parse().unwrap(), prefix: 32 };
        let v6 = IpConfig { ip: "2001:db8::1".parse().unwrap(), prefix: 128 };
        let mut rule = service
            .store
            .insert(config(
                true,
                vec![
                    FirewallBlacklistSource::Config(IpConfig { prefix: 33, ..v4.clone() }),
                    FirewallBlacklistSource::Config(IpConfig { prefix: 129, ..v6.clone() }),
                    FirewallBlacklistSource::Config(IpConfig { prefix: 256, ..v4.clone() }),
                    FirewallBlacklistSource::Config(v4.clone()),
                    FirewallBlacklistSource::Config(v6.clone()),
                ],
            ))
            .await
            .unwrap()
            .new;

        assert!(service.refresh_blacklist(None).await.is_err());
        assert_eq!(batches.try_recv().unwrap(), (HashSet::from([v4.clone(), v6.clone()]), vec![]));
        {
            let published = service.published.lock().await;
            assert_eq!(published.unconfirmed, HashSet::from([v4.clone()]));
            assert_eq!(published.by_rule[&rule.id], std::slice::from_ref(&v6));
        }

        // Correct the rule and drop both old prefixes. A failed IPv4 deletion
        // must not cause the already successful IPv6 deletion to be retried.
        rule.source = vec![FirewallBlacklistSource::Config(IpConfig { prefix: 24, ..v4.clone() })];
        let fixed = IpConfig { ip: "192.0.2.0".parse().unwrap(), prefix: 24 };
        service.store.update(rule.clone()).await.unwrap();
        firewall.fail.store(true, Ordering::Relaxed);
        assert!(service.refresh_blacklist(None).await.is_err());
        let (new, removed) = batches.try_recv().unwrap();
        assert_eq!(new, HashSet::from([fixed.clone()]));
        assert_eq!(removed.into_iter().collect::<HashSet<_>>(), HashSet::from([v4.clone(), v6]));
        service.refresh_blacklist(None).await.unwrap();
        assert_eq!(batches.try_recv().unwrap(), (HashSet::from([fixed.clone()]), vec![v4]));
        assert!(service.published.lock().await.unconfirmed.is_empty());

        service.delete(rule.id).await.unwrap();
        assert_eq!(batches.try_recv().unwrap(), (HashSet::new(), vec![fixed]));
        assert!(service.published.lock().await.by_rule.is_empty());
    }

    #[tokio::test]
    async fn lag_retry_deletes_only_unreferenced_geo_prefixes_after_a_failed_publish() {
        use super::*;
        use crate::config_service::observer_test_support::retry_lagged_read;
        use landscape_common::database::store::InternalConfigStore;
        use landscape_common::domain::geo::{GeoIpDirectItem, GeoIpSource, GeoIpSourceConfig};
        use tokio::time::{Duration, timeout};

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let geo = GeoIpService::new_for_test(db.clone()).await;
        let removed = IpConfig { ip: "192.0.2.0".parse().unwrap(), prefix: 24 };
        let shared = IpConfig { ip: "2001:db8::".parse().unwrap(), prefix: 48 };
        let source = |values| GeoIpSource::Direct {
            data: vec![GeoIpDirectItem { key: "CN".into(), values }],
        };
        let mut geo_config = geo
            .insert(GeoIpSourceConfig {
                id: Uuid::new_v4(),
                update_at: 0.0,
                name: "geoip".into(),
                enable: true,
                source: source(vec![removed.clone(), shared.clone()]),
            })
            .await
            .unwrap();
        let store = db.firewall_blacklist_store();
        store
            .insert_unchecked(config(true, vec![FirewallBlacklistSource::GeoKey(geo_key("CN"))]))
            .await
            .unwrap();
        let other = store
            .insert_unchecked(config(true, vec![FirewallBlacklistSource::Config(shared.clone())]))
            .await
            .unwrap()
            .new;
        let (calls, mut published) = mpsc::unbounded_channel();
        let firewall = Arc::new(Firewall { fail: AtomicBool::new(false), calls });
        let service = FirewallBlacklistService::new(
            db,
            geo.clone(),
            broadcast::channel(1).1,
            firewall.clone(),
        )
        .await;
        assert_eq!(
            published.try_recv().unwrap(),
            (HashSet::from([removed.clone(), shared.clone()]), vec![])
        );
        geo_config.source = source(vec![]);
        geo.update(geo_config).await.unwrap();

        let (tx, rx) = broadcast::channel(1);
        for _ in 0..3 {
            tx.send(DstIpEvent::GeoIpUpdated { changed_keys: HashSet::new() }).unwrap();
        }
        firewall.fail.store(true, Ordering::Relaxed);
        let mut this = service.clone();
        let task = retry_lagged_read(&store, "firewall_blacklist_configs", |conn| async move {
            this.store = FirewallBlacklistRepository::new(conn);
            observe_geo_changes(rx, "firewall", &this.resync, |keys| this.refresh_blacklist(keys))
                .await;
        })
        .await;
        // The first publication fails. The next one must still delete the lost prefix.
        let limit = Duration::from_secs(5);
        for _ in 0..2 {
            let (new, old) = timeout(limit, published.recv()).await.unwrap().unwrap();
            assert_eq!(new, HashSet::from([shared.clone()]));
            assert_eq!(old, std::slice::from_ref(&removed));
        }
        drop(tx);
        timeout(limit, task).await.unwrap().unwrap();
        service.delete(other.id).await.unwrap();
        assert_eq!(published.try_recv().unwrap(), (HashSet::new(), vec![shared]));
    }

    #[tokio::test]
    async fn blacklist_observer_resyncs_after_lag_then_filters_geo_updates() {
        use super::*;
        use landscape_common::database::store::InternalConfigStore;
        use landscape_database::repository::Repository;
        use sea_orm::ConnectionTrait;
        use tokio::time::{Duration, timeout};

        struct Blacklist(mpsc::UnboundedSender<Vec<IpConfig>>);
        impl FirewallDataplane for Blacklist {
            fn sync_blacklist(&self, ips: Vec<IpConfig>, _: Vec<IpConfig>) {
                self.0.send(ips).unwrap();
            }
        }

        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let store = db.firewall_blacklist_store();
        let ip = |n| {
            FirewallBlacklistSource::Config(IpConfig {
                ip: std::net::Ipv4Addr::new(192, 0, 2, n).into(),
                prefix: 32,
            })
        };
        store.insert_unchecked(config(true, vec![ip(1)])).await.unwrap();
        store
            .insert_unchecked(config(
                true,
                vec![ip(2), FirewallBlacklistSource::GeoKey(geo_key("CN"))],
            ))
            .await
            .unwrap();
        let geo = GeoIpService::new_for_test(db.clone()).await;
        let (tx, rx) = broadcast::channel(64);
        for _ in 0..129 {
            tx.send(DstIpEvent::GeoIpUpdated { changed_keys: HashSet::new() }).unwrap();
        }
        let (calls, mut synced) = mpsc::unbounded_channel();
        let service = FirewallBlacklistService::new(db, geo, rx, Arc::new(Blacklist(calls))).await;
        let limit = Duration::from_secs(5);
        assert_eq!(synced.try_recv().unwrap().len(), 2);
        assert_eq!(timeout(limit, synced.recv()).await.unwrap().unwrap().len(), 2);

        tx.send(DstIpEvent::GeoIpUpdated {
            changed_keys: HashSet::from([GeoFileCacheKey {
                name: "geoip".into(),
                key: "CN".into(),
            }]),
        })
        .unwrap();
        let changed = timeout(limit, synced.recv()).await.unwrap().unwrap();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].ip, std::net::Ipv4Addr::new(192, 0, 2, 2));

        store.db().execute_unprepared("DROP TABLE firewall_blacklist_configs").await.unwrap();
        assert!(service.refresh_blacklist(None).await.is_err());
        assert!(synced.is_empty());
    }

    #[test]
    fn only_blacklists_referencing_changed_geo_keys_are_selected() {
        let configs = vec![
            config(true, vec![FirewallBlacklistSource::GeoKey(geo_key("CN"))]),
            config(true, vec![FirewallBlacklistSource::GeoKey(geo_key("US"))]),
            config(
                true,
                vec![FirewallBlacklistSource::Config(IpConfig {
                    ip: "192.0.2.1".parse().unwrap(),
                    prefix: 24,
                })],
            ),
            config(false, vec![FirewallBlacklistSource::GeoKey(geo_key("CN"))]),
        ];
        let changed =
            HashSet::from([GeoFileCacheKey { name: "geoip".to_string(), key: "CN".to_string() }]);

        let affected = affected_blacklist_configs(configs, &changed);
        assert_eq!(affected.len(), 1);
        assert!(matches!(
            affected[0].source[0],
            FirewallBlacklistSource::GeoKey(ref key) if key.key == "CN"
        ));
    }
}
