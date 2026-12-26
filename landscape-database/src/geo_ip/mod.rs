pub mod entity;
pub mod repository;

#[cfg(test)]
mod tests {
    use crate::provider::LandscapeDBServiceProvider;
    use landscape_common::{
        database::store::{ConfigStore, InternalConfigStore},
        domain::init::InitConfig,
        error::LdApiErrorInfo,
    };
    use serde_json::json;

    #[tokio::test]
    async fn geoip_options_are_rejected_before_writes_and_snapshot_replacement() {
        let db = LandscapeDBServiceProvider::mem_test_db().await;
        let blacklist = db.firewall_blacklist_store();
        let dst = db.dst_ip_rule_store();
        let valid = json!({"t":"geo_key", "name":"test", "key":"CN"});
        let invalid = json!({"t":"geo_key", "name":"test", "key":"CN", "inverse":true});
        let mut cfg: InitConfig = serde_json::from_value(json!({
            "firewall_blacklists": [
                {"enable":true, "remark":"", "source":[valid]},
                {"enable":true, "remark":"", "source":[invalid]}
            ],
            "dst_ip_mark": [
                {"enable":true, "index":1, "remark":"", "source":[valid]},
                {"enable":true, "index":2, "remark":"", "source":[invalid]}
            ]
        }))
        .unwrap();

        let code = "geo_ip.unsupported_key_options";
        assert_eq!(
            blacklist.insert_many(cfg.firewall_blacklists.clone()).await.unwrap_err().error_id(),
            code
        );
        assert_eq!(dst.insert_many(cfg.dst_ip_mark.clone()).await.unwrap_err().error_id(), code);
        assert!(blacklist.list().await.unwrap().is_empty());
        assert!(dst.list().await.unwrap().is_empty());

        // Legacy rows must remain readable and repairable or removable.
        let rule = dst.insert_unchecked(cfg.dst_ip_mark[1].clone()).await.unwrap().new;
        let row = dst.find_by_id(rule.id).await.unwrap().unwrap();
        assert_eq!(dst.update(row).await.unwrap_err().error_id(), code);
        assert!(dst.delete_and_get(rule.id).await.unwrap().is_some());
        let old = blacklist.insert_unchecked(cfg.firewall_blacklists[1].clone()).await.unwrap().new;
        let mut row = blacklist.find_by_id(old.id).await.unwrap().unwrap();
        assert_eq!(blacklist.update(row.clone()).await.unwrap_err().error_id(), code);
        row.source = cfg.firewall_blacklists[0].source.clone();
        blacklist.update(row).await.unwrap();
        assert_eq!(dst.insert(cfg.dst_ip_mark[1].clone()).await.unwrap_err().error_id(), code);

        let dst_rules = std::mem::take(&mut cfg.dst_ip_mark);
        assert_eq!(db.truncate_and_fit_from(Some(cfg)).await.unwrap_err().error_id(), code);
        let cfg = InitConfig { dst_ip_mark: dst_rules, ..Default::default() };
        assert_eq!(db.truncate_and_fit_from(Some(cfg)).await.unwrap_err().error_id(), code);
        assert!(blacklist.find_by_id(old.id).await.unwrap().is_some());
        assert!(dst.list().await.unwrap().is_empty());
    }
}
