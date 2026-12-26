<script setup lang="ts">
import {
  get_geo_site_config,
  create_geo_site_config,
  update_geo_site_config,
} from "@/api/geo/site";
import type {
  GeoSiteSourceConfig,
  GeoSiteSource,
  GeoSiteDirectItem,
  GeoSiteFileConfig,
} from "@landscape-router/types/api/schemas";
import { FormInst, FormRules } from "naive-ui";
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { adguardKeys, MAX_GEO_KEY_BYTES } from "@/lib/geo/adguard";
import AdguardRuleInfo from "./AdguardRuleInfo.vue";

const emit = defineEmits(["refresh"]);

const show = defineModel<boolean>("show", { required: true });
interface Prop {
  id: string | null;
}
const props = defineProps<Prop>();
const commit_spin = ref(false);
const { t } = useI18n();

const rule = ref<GeoSiteSourceConfig>();
const rule_json = ref<string>("");

const sourceType = ref<"url" | "direct" | "adguard_home">("url");

async function enter() {
  if (props.id !== null) {
    rule.value = await get_geo_site_config(props.id);
    sourceType.value = rule.value.source.t;
  } else {
    sourceType.value = "url";
    rule.value = {
      name: "",
      enable: true,
      source: { t: "url", url: "", next_update_at: 0, geo_keys: [] },
    };
  }
  rule_json.value = JSON.stringify(rule.value);
}

function switchSourceType(t: "url" | "direct" | "adguard_home") {
  if (!rule.value) return;
  if (t === "url") {
    rule.value.source = { t: "url", url: "", next_update_at: 0, geo_keys: [] };
  } else if (t === "direct") {
    rule.value.source = { t: "direct", data: [] };
  } else {
    rule.value.source = {
      t: "adguard_home",
      url: "",
      next_update_at: 0,
      key: "ADGUARD",
    };
  }
}

const isModified = computed(() => {
  return JSON.stringify(rule.value) !== rule_json.value;
});

const rule_enabled = computed({
  get() {
    return rule.value?.enable ?? false;
  },
  set(value: boolean) {
    if (rule.value) {
      rule.value.enable = value;
    }
  },
});

async function saveRule() {
  if (!formRef.value || !keys.value.base) return;
  try {
    await formRef.value.validate();
  } catch (err) {
    return;
  }

  if (rule.value) {
    try {
      commit_spin.value = true;
      if (props.id) {
        await update_geo_site_config(props.id, rule.value);
      } else {
        await create_geo_site_config(rule.value);
      }
      show.value = false;
      emit("refresh");
    } finally {
      commit_spin.value = false;
    }
  }
}

// Direct mode helpers
function addDirectItem() {
  if (!rule.value || rule.value.source.t !== "direct") return;
  rule.value.source.data.push({ key: "", values: [] });
}

function removeDirectItem(index: number) {
  if (!rule.value || rule.value.source.t !== "direct") return;
  rule.value.source.data.splice(index, 1);
}

const adguard_url = computed({
  get: () =>
    rule.value?.source.t === "adguard_home" ? rule.value.source.url : "",
  set: (v: string) => {
    if (rule.value?.source.t === "adguard_home") rule.value.source.url = v;
  },
});
const adguard_key = computed({
  get: () =>
    rule.value?.source.t === "adguard_home" ? rule.value.source.key : undefined,
  set: (v: string | null) => {
    if (rule.value?.source.t === "adguard_home")
      rule.value.source.key = v ?? "";
  },
});
const keys = computed(() => adguardKeys(adguard_key.value));
const keyFeedback = computed(() => {
  const { base, skipped } = keys.value;
  if (!base) {
    return t("geo.geo_site.adguard_key_too_long", { limit: MAX_GEO_KEY_BYTES });
  }
  if (skipped.length) {
    return t("geo.geo_site.adguard_skipped_keys", {
      limit: MAX_GEO_KEY_BYTES,
      suffixes: skipped.join(", "),
    });
  }
});

function addDomainToItem(item: GeoSiteDirectItem) {
  item.values.push({ match_type: "domain", value: "", attributes: [] });
}

function removeDomainFromItem(item: GeoSiteDirectItem, index: number) {
  item.values.splice(index, 1);
}

const formRef = ref<FormInst | null>(null);

const rules: FormRules = {
  name: [
    {
      required: true,
      validator: (rule, value: string) => {
        if (!value) {
          return new Error(t("geo.common.name_required"));
        }
        const nameRegex = /^[a-zA-Z0-9._-]+$/;
        if (!nameRegex.test(value)) {
          return new Error(t("geo.common.name_invalid"));
        }
        return true;
      },
      trigger: ["input", "blur"],
    },
  ],
};

const matchTypeOptions = [
  { label: "Domain", value: "domain" },
  { label: "Full", value: "full" },
  { label: "Plain", value: "plain" },
  { label: "Regex", value: "regex" },
];
</script>
<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="rule_enabled"
    :title="t('geo.geo_site.title')"
    :switch-disabled="!rule"
    width="600px"
    @after-enter="enter"
  >
    <n-form
      v-if="rule"
      style="flex: 1"
      ref="formRef"
      :model="rule"
      :rules="rules"
      :cols="5"
    >
      <n-grid :cols="5">
        <n-form-item-gi :label="t('geo.common.source_type')" :span="5">
          <n-radio-group
            v-model:value="sourceType"
            @update:value="switchSourceType"
          >
            <n-radio value="url">{{ t("geo.common.source_url_mode") }}</n-radio>
            <n-radio value="direct">{{
              t("geo.common.source_direct_mode")
            }}</n-radio>
            <n-radio value="adguard_home">
              {{ t("geo.common.source_adguard_home_mode") }}
              <span
                style="
                  display: inline-flex;
                  vertical-align: middle;
                  margin-left: 4px;
                "
              >
                <AdguardRuleInfo :keys="keys" />
              </span>
            </n-radio>
          </n-radio-group>
        </n-form-item-gi>

        <n-form-item-gi
          :label="t('geo.common.name_unique')"
          path="name"
          :span="5"
        >
          <n-input v-model:value="rule.name" clearable />
        </n-form-item-gi>

        <!-- URL mode -->
        <template v-if="rule.source.t === 'url'">
          <n-form-item-gi :label="t('geo.common.source_url')" :span="5">
            <n-input v-model:value="rule.source.url" clearable />
          </n-form-item-gi>
        </template>

        <!-- Direct mode -->
        <template v-if="rule.source.t === 'direct'">
          <n-form-item-gi :label="t('geo.geo_site.domain_list')" :span="5">
            <n-flex vertical style="width: 100%">
              <n-card
                v-for="(item, idx) in rule.source.data"
                :key="idx"
                size="small"
              >
                <template #header>
                  <n-input
                    v-model:value="item.key"
                    :placeholder="t('geo.common.key')"
                    size="small"
                  />
                </template>
                <template #header-extra>
                  <n-button
                    size="small"
                    type="error"
                    secondary
                    @click="removeDirectItem(idx)"
                  >
                    {{ t("geo.common.remove") }}
                  </n-button>
                </template>
                <n-flex vertical>
                  <n-flex
                    v-for="(domain, dIdx) in item.values"
                    :key="dIdx"
                    :wrap="false"
                    align="center"
                  >
                    <n-select
                      v-model:value="domain.match_type"
                      :options="matchTypeOptions"
                      size="small"
                      style="width: 120px"
                    />
                    <n-input
                      v-model:value="domain.value"
                      :placeholder="t('geo.geo_site.domain_placeholder')"
                      size="small"
                      style="flex: 1"
                    />
                    <n-button
                      size="small"
                      type="error"
                      quaternary
                      @click="removeDomainFromItem(item, dIdx)"
                    >
                      X
                    </n-button>
                  </n-flex>
                  <n-button size="small" dashed @click="addDomainToItem(item)">
                    {{ t("geo.geo_site.add_domain") }}
                  </n-button>
                </n-flex>
              </n-card>
              <n-button dashed @click="addDirectItem">
                {{ t("geo.common.add_key_group") }}
              </n-button>
            </n-flex>
          </n-form-item-gi>
        </template>

        <!-- AdGuard Home mode -->
        <template v-if="rule.source.t === 'adguard_home'">
          <n-form-item-gi :label="t('geo.common.source_url')" :span="5">
            <n-input
              v-model:value="adguard_url"
              clearable
              placeholder="https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
            />
          </n-form-item-gi>
          <n-form-item-gi
            :label="t('geo.geo_site.adguard_key')"
            :span="5"
            :validation-status="
              !keys.base ? 'error' : keys.skipped.length ? 'warning' : undefined
            "
            :feedback="keyFeedback"
          >
            <n-input
              v-model:value="adguard_key"
              clearable
              placeholder="ADGUARD"
            />
          </n-form-item-gi>
        </template>
      </n-grid>
    </n-form>
    <template #footer>
      <n-flex justify="space-between">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button
          :loading="commit_spin"
          @click="saveRule"
          :disabled="!isModified || !keys.base"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
