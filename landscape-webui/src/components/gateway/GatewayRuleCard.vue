<script setup lang="ts">
import { delete_gateway_rule } from "@/api/gateway";
import type {
  HttpPathGroup,
  HttpUpstreamConfig,
  HttpUpstreamRuleConfig,
} from "@landscape-router/types/api/schemas";
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import { usePreferenceStore } from "@/stores/app/preference";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useMessage } from "naive-ui";

const prefStore = usePreferenceStore();
const frontEndStore = useFrontEndStore();
const message = useMessage();
const { t } = useI18n();
const rule = defineModel<HttpUpstreamRuleConfig>("rule", { required: true });

const show_edit_modal = ref(false);

const emit = defineEmits(["refresh"]);

function openEditModal() {
  const selection = window.getSelection();
  if (selection && selection.toString().length > 0) {
    return;
  }
  if (rule.value.match_rule.t === "legacy_path_prefix") {
    message.warning(t("gateway.legacy_read_only"));
    return;
  }
  show_edit_modal.value = true;
}

async function del() {
  if (rule.value.id) {
    await delete_gateway_rule(rule.value.id);
    emit("refresh");
  }
}

function matchTypeLabel(): string {
  const mr = rule.value.match_rule;
  if (mr.t === "host") return t("gateway.type_host");
  if (mr.t === "sni_proxy") return t("gateway.type_sni_proxy");
  if (mr.t === "legacy_path_prefix")
    return t("gateway.type_legacy_path_prefix");
  return t("common.unknown");
}

function matchTypeTag(): "success" | "info" | "warning" {
  const mr = rule.value.match_rule;
  if (mr.t === "host") return "success";
  if (mr.t === "sni_proxy") return "warning";
  return "info";
}

function upstreamSummary(upstream: HttpUpstreamConfig): string {
  const targets = upstream.targets;
  if (targets.length === 0) return "-";
  if (targets.length === 1) {
    const target = targets[0];
    return `${frontEndStore.MASK_INFO(target.address)}:${target.port}${target.tls ? " (TLS)" : ""}`;
  }
  return `${targets.length} targets`;
}

function pathGroups(): HttpPathGroup[] {
  if (rule.value.match_rule.t !== "host") return [];
  return rule.value.match_rule.path_groups ?? [];
}
</script>

<template>
  <div class="gateway-card-wrapper">
    <n-card
      size="small"
      class="gateway-card"
      :class="{ 'is-disabled': !rule.enable }"
      hoverable
      :bordered="false"
      embedded
      @click="openEditModal()"
    >
      <template #header>
        <StatusTitle
          :enable="rule.enable"
          :remark="frontEndStore.MASK_INFO(rule.name)"
        />
      </template>

      <template #header-extra>
        <n-flex size="small">
          <n-button
            v-if="rule.match_rule.t !== 'legacy_path_prefix'"
            secondary
            size="small"
            type="warning"
            @click.stop="openEditModal()"
          >
            {{ t("common.edit") }}
          </n-button>

          <n-popconfirm @positive-click="del()">
            <template #trigger>
              <n-button secondary size="small" type="error" @click.stop>
                {{ t("common.delete") }}
              </n-button>
            </template>
            {{ t("common.confirm_delete") }}
          </n-popconfirm>
        </n-flex>
      </template>

      <n-grid :cols="2" :x-gap="12" style="margin-bottom: 4px">
        <n-gi>
          <div class="stat-box">
            <div class="stat-label">{{ t("gateway.match_type") }}</div>
            <div class="stat-value-row">
              <n-tag :type="matchTypeTag()" size="small" :bordered="false">
                {{ matchTypeLabel() }}
              </n-tag>
            </div>
          </div>
        </n-gi>
        <n-gi>
          <div class="stat-box">
            <div class="stat-label">
              {{
                rule.match_rule.t === "host"
                  ? t("gateway.default_upstream")
                  : t("gateway.upstream")
              }}
            </div>
            <div class="stat-value-row">
              <div
                class="stat-value mono"
                :title="upstreamSummary(rule.upstream)"
              >
                {{ upstreamSummary(rule.upstream) }}
              </div>
            </div>
          </div>
        </n-gi>
      </n-grid>

      <n-divider style="margin: 8px 0 12px 0" />

      <div class="match-container">
        <div class="section-label">
          {{ t("gateway.domains") }} ({{ (rule.domains ?? []).length }})
        </div>
        <n-scrollbar style="max-height: 80px; padding-right: 4px">
          <n-flex :size="4" style="padding: 2px">
            <n-tag
              v-for="domain in rule.domains ?? []"
              :key="domain"
              size="small"
              :bordered="false"
            >
              {{ frontEndStore.MASK_INFO(domain) }}
            </n-tag>
          </n-flex>
        </n-scrollbar>
      </div>

      <template v-if="rule.match_rule.t === 'host'">
        <n-divider style="margin: 8px 0 12px 0" />

        <div class="match-container">
          <div class="section-label">
            {{ t("gateway.path_groups") }} ({{ pathGroups().length }})
          </div>
          <n-scrollbar style="max-height: 100px; padding-right: 4px">
            <n-flex v-if="pathGroups().length > 0" vertical :size="6">
              <n-flex
                v-for="(group, index) in pathGroups()"
                :key="`${group.prefix}-${index}`"
                justify="space-between"
                align="center"
                style="padding: 2px 0"
              >
                <n-flex align="center" size="small">
                  <n-tag size="small" :bordered="false">
                    {{ frontEndStore.MASK_INFO(group.prefix) }}
                  </n-tag>
                  <n-text depth="3" style="font-size: 12px">
                    {{
                      group.rewrite_mode === "strip_prefix"
                        ? t("gateway.rewrite_strip_prefix")
                        : t("gateway.rewrite_preserve")
                    }}
                  </n-text>
                </n-flex>
                <n-text depth="3" style="font-size: 12px">
                  {{ upstreamSummary(group.upstream) }}
                </n-text>
              </n-flex>
            </n-flex>
            <n-text v-else depth="3" style="font-size: 12px">
              {{ t("gateway.no_path_groups") }}
            </n-text>
          </n-scrollbar>
        </div>
      </template>

      <template v-else-if="rule.match_rule.t === 'legacy_path_prefix'">
        <n-divider style="margin: 8px 0 12px 0" />

        <div class="match-container">
          <div class="section-label">{{ t("gateway.path_prefix") }}</div>
          <n-text code>{{
            frontEndStore.MASK_INFO(rule.match_rule.prefix)
          }}</n-text>
        </div>
      </template>

      <div class="card-footer">
        <n-text depth="3" style="font-size: 12px">
          {{ t("common.updated_at") }}
          <n-time
            :time="rule.update_at"
            format="yyyy-MM-dd HH:mm"
            :time-zone="prefStore.timezone"
          />
        </n-text>
      </div>
    </n-card>

    <GatewayRuleEditModal
      @refresh="emit('refresh')"
      :rule_id="rule.id"
      v-model:show="show_edit_modal"
    />
  </div>
</template>

<style scoped>
.gateway-card-wrapper {
  display: flex;
  flex: 1;
  min-width: 360px;
}

.gateway-card {
  flex: 1;
  border-radius: 4px;
  transition: all 0.2s ease-in-out;
  border: 1px solid transparent;
  cursor: pointer;
}

.gateway-card.is-disabled {
  opacity: 0.7;
  border-color: var(--n-error-color);
}

.stat-box {
  display: flex;
  flex-direction: column;
}

.stat-label {
  font-size: 12px;
  color: var(--n-text-color-3);
  margin-bottom: 2px;
}

.stat-value-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-height: 24px;
}

.stat-value {
  font-size: 14px;
  font-weight: 500;
  line-height: 1.2;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}

.stat-value.mono {
  font-family: var(--font-mono);
}

.match-container {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.section-label {
  font-size: 12px;
  color: var(--n-text-color-3);
}

.card-footer {
  margin-top: 12px;
  display: flex;
  justify-content: flex-end;
}
</style>
