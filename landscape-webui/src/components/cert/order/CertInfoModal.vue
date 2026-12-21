<script setup lang="ts">
import ResourceLink from "@/components/common/ResourceLink.vue";
import { computed, ref, watch } from "vue";
import type {
  CertAccountConfig,
  CertConfig,
  CertParsedInfo,
} from "@landscape-router/types/api/schemas";
import { get_cert_account } from "@/api/domain/cert/account";
import { get_cert_info } from "@/api/domain/cert/order";
import { useI18n } from "vue-i18n";
import { useFrontEndStore } from "@/stores/app/front_end_config";

const show = defineModel<boolean>("show", { required: true });

const props = defineProps<{
  cert: CertConfig | null;
}>();

const { t } = useI18n();
const frontEndStore = useFrontEndStore();
const parsed_info = ref<CertParsedInfo | null>(null);
const parsed_loading = ref(false);
const parsed_error = ref("");
const acme_account = ref<CertAccountConfig | null>(null);
const collapse_names = ref<string[]>([]);

function format_ts(ts?: number | null) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString();
}

function mask_display(value?: string | null) {
  if (!value || value === "-") return "-";
  return frontEndStore.MASK_INFO(value);
}

function download_text_file(filename: string, content: string) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function download_cert() {
  if (!props.cert) return;
  const cert = props.cert.certificate ?? "";
  const chain = props.cert.certificate_chain ?? "";
  const content = [cert.trim(), chain.trim()].filter(Boolean).join("\n\n");
  if (!content) return;
  const name = `${props.cert.name || "certificate"}.pem`;
  download_text_file(name, content);
}

function download_key() {
  if (!props.cert?.private_key) return;
  const name = `${props.cert.name || "private-key"}.key.pem`;
  download_text_file(name, props.cert.private_key);
}

const status_key = computed(() => {
  if (!props.cert?.status) return "-";
  return t(`cert.status_${props.cert.status}`);
});

const cert_type_key = computed(() => {
  const ct = props.cert?.cert_type;
  if (!ct) return "-";
  if (ct.t === "acme") return t("cert.type_acme");
  if (ct.t === "generated") return t("cert.type_generated");
  return t("cert.type_manual");
});

async function fetch_parsed_info() {
  if (!props.cert?.id) {
    parsed_info.value = null;
    parsed_error.value = "";
    return;
  }
  // Certificate not issued yet: skip fetching to avoid a misleading
  // "issuance failed: No certificate content" error. The empty state
  // (cert.no_cert_content) is shown instead.
  if (!props.cert.certificate) {
    parsed_info.value = null;
    parsed_error.value = "";
    return;
  }
  parsed_loading.value = true;
  parsed_error.value = "";
  try {
    parsed_info.value = await get_cert_info(props.cert.id);
  } catch (e: any) {
    parsed_info.value = null;
    parsed_error.value = e?.message || t("cert.cert_parse_failed");
  } finally {
    parsed_loading.value = false;
  }
}

const acme_account_status_label = computed(() => {
  const status = acme_account.value?.status;
  if (!status) return "";
  return t(`cert.status_${status}`);
});

async function fetch_acme_account() {
  const ct = props.cert?.cert_type;
  if (!ct || ct.t !== "acme" || !ct.account_id) {
    acme_account.value = null;
    return;
  }
  try {
    acme_account.value = await get_cert_account(ct.account_id);
  } catch {
    acme_account.value = null;
  }
}

watch(
  [show, () => props.cert?.id],
  ([visible]) => {
    if (visible) {
      fetch_parsed_info();
      fetch_acme_account();
    }
  },
  { immediate: true },
);
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    class="custom-card"
    style="width: min(960px, 92vw)"
    :title="t('cert.cert_info_title')"
    :bordered="false"
  >
    <n-empty v-if="!cert" />

    <n-flex v-else vertical :size="12">
      <n-descriptions bordered :column="2" label-placement="left">
        <n-descriptions-item :label="t('cert.cert_name')">
          {{ mask_display(cert.name || "-") }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.cert_type')">
          {{ mask_display(cert_type_key) }}
        </n-descriptions-item>
        <n-descriptions-item
          v-if="cert.cert_type?.t === 'acme' && cert.cert_type.account_id"
          :label="t('cert.acme_account')"
        >
          <ResourceLink
            resource="certAccount"
            :resource-id="cert.cert_type.account_id"
            >{{
              mask_display(
                acme_account?.id === cert.cert_type.account_id
                  ? acme_account.name
                  : cert.cert_type.account_id,
              )
            }}</ResourceLink
          >
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.cert_status')">
          {{ mask_display(status_key) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.cert_issued_at')">
          {{ mask_display(format_ts(cert.issued_at)) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.cert_expires')">
          {{ mask_display(format_ts(cert.expires_at)) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.for_api')">
          {{ cert.for_api ? t("common.enable") : t("common.disable") }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('cert.for_gateway')">
          {{ cert.for_gateway ? t("common.enable") : t("common.disable") }}
        </n-descriptions-item>
      </n-descriptions>

      <n-card size="small">
        <template #header>{{ t("cert.cert_domains") }}</template>
        <n-flex size="small" wrap>
          <n-tag
            v-for="domain in cert.domains"
            :key="domain"
            size="small"
            bordered
          >
            {{ mask_display(domain) }}
          </n-tag>
          <span v-if="!cert.domains?.length">-</span>
        </n-flex>
      </n-card>

      <n-card size="small">
        <template #header>{{ t("cert.cert_parsed_title") }}</template>
        <template #header-extra>
          <n-flex size="small">
            <n-button
              size="small"
              secondary
              :disabled="!(cert?.certificate || cert?.certificate_chain)"
              @click="download_cert"
            >
              {{ t("cert.download_cert") }}
            </n-button>
            <n-button
              size="small"
              secondary
              :disabled="!cert?.private_key"
              @click="download_key"
            >
              {{ t("cert.download_key") }}
            </n-button>
          </n-flex>
        </template>
        <n-spin :show="parsed_loading">
          <n-alert
            v-if="parsed_error"
            type="warning"
            :show-icon="true"
            style="margin-bottom: 8px"
          >
            {{ parsed_error }}
          </n-alert>
          <n-descriptions
            v-if="parsed_info"
            bordered
            :column="1"
            label-placement="left"
          >
            <n-descriptions-item :label="t('cert.cert_subject')">
              {{ mask_display(parsed_info.subject || "-") }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_issuer')">
              {{ mask_display(parsed_info.issuer || "-") }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_serial_number')">
              {{ mask_display(parsed_info.serial_number || "-") }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_signature_algorithm')">
              {{ mask_display(parsed_info.signature_algorithm || "-") }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_not_before')">
              {{ mask_display(format_ts(parsed_info.not_before)) }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_not_after')">
              {{ mask_display(format_ts(parsed_info.not_after)) }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_fingerprint_sha256')">
              {{ mask_display(parsed_info.fingerprint_sha256 || "-") }}
            </n-descriptions-item>
            <n-descriptions-item :label="t('cert.cert_san')">
              <n-flex size="small" wrap>
                <n-tag
                  v-for="domain in parsed_info.subject_alt_names"
                  :key="domain"
                  size="small"
                >
                  {{ mask_display(domain) }}
                </n-tag>
                <span v-if="!parsed_info.subject_alt_names?.length">-</span>
              </n-flex>
            </n-descriptions-item>
          </n-descriptions>
          <n-empty
            v-else-if="!parsed_error"
            :description="t('cert.no_cert_content')"
          />
        </n-spin>
      </n-card>

      <n-collapse v-model:expanded-names="collapse_names">
        <n-collapse-item :title="t('cert.raw_pem_title')" name="raw_pem">
          <n-flex vertical :size="8">
            <n-form-item :label="t('cert.upload_cert')">
              <n-input
                :value="cert.certificate || ''"
                type="textarea"
                :rows="6"
                readonly
                :placeholder="t('cert.no_cert_content')"
              />
            </n-form-item>

            <n-form-item :label="t('cert.upload_chain')">
              <n-input
                :value="cert.certificate_chain || ''"
                type="textarea"
                :rows="4"
                readonly
                :placeholder="t('cert.no_cert_content')"
              />
            </n-form-item>

            <n-form-item :label="t('cert.cert_private_key')">
              <n-input
                :value="cert.private_key || ''"
                type="textarea"
                :rows="6"
                readonly
                :placeholder="t('cert.no_cert_content')"
              />
            </n-form-item>
          </n-flex>
        </n-collapse-item>
      </n-collapse>

      <n-alert
        v-if="acme_account && acme_account.status !== 'registered'"
        type="warning"
        :show-icon="true"
      >
        <template #header>{{ t("cert.account_status_alert_title") }}</template>
        {{
          t("cert.account_status_alert_desc", {
            name: mask_display(acme_account.name),
            status: acme_account_status_label,
          })
        }}
        <template v-if="acme_account.status_message">
          ({{ mask_display(acme_account.status_message) }})
        </template>
      </n-alert>

      <n-alert v-if="cert.status_message" type="warning" :show-icon="true">
        <template #header>{{ t("cert.cert_status_message") }}</template>
        {{ mask_display(cert.status_message) }}
      </n-alert>
    </n-flex>

    <template #footer>
      <n-flex justify="end">
        <n-button @click="show = false">{{ t("common.close") }}</n-button>
      </n-flex>
    </template>
  </n-modal>
</template>
