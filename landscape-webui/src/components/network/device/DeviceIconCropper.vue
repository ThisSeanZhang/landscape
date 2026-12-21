<script setup lang="ts">
import { ref, watchEffect } from "vue";
import { useI18n } from "vue-i18n";
import { useMessage } from "naive-ui";
import { iconPng } from "./iconUpload";

const props = defineProps<{ image: HTMLImageElement }>();
const emit = defineEmits<{ cancel: []; confirm: [png: string] }>();
const { t } = useI18n();
const message = useMessage();
const preview = ref<HTMLCanvasElement>();
const samples = ref<HTMLCanvasElement[]>([]);
const zoom = ref(100);
const x = ref(0);
const y = ref(0);

// Work in fractions of the square so zoom and pan survive layout changes.
const { naturalWidth, naturalHeight } = props.image;
const longest = Math.max(naturalWidth, naturalHeight);
const width = naturalWidth / longest;
const height = naturalHeight / longest;
function clampOffset(offset: number, extent: number) {
  const limit = Math.abs((extent * zoom.value) / 100 - 1) / 2;
  return Math.min(limit, Math.max(-limit, offset));
}
function move(dx: number, dy: number) {
  x.value = clampOffset(x.value + dx, width);
  y.value = clampOffset(y.value + dy, height);
}
function scale(value: number, anchorX = 0, anchorY = 0) {
  const ratio = value / zoom.value;
  zoom.value = value;
  x.value = clampOffset(anchorX + (x.value - anchorX) * ratio, width);
  y.value = clampOffset(anchorY + (y.value - anchorY) * ratio, height);
}
function wheel(event: WheelEvent) {
  const box = preview.value?.getBoundingClientRect();
  if (!box || !event.deltaY || event.ctrlKey || event.metaKey) return;
  event.preventDefault();
  const delta = event.deltaMode === 0 ? event.deltaY : event.deltaY * 16;
  const next = Math.round(zoom.value * Math.exp(-delta * 0.0015));
  scale(
    Math.min(500, Math.max(100, next)),
    (event.clientX - box.left) / box.width - 0.5,
    (event.clientY - box.top) / box.height - 0.5,
  );
}
function reset() {
  zoom.value = 100;
  x.value = y.value = 0;
}

watchEffect(() => {
  const canvas = preview.value;
  const ctx = canvas?.getContext("2d");
  if (!canvas || !ctx) return;
  const size = canvas.width;
  const w = (size * width * zoom.value) / 100;
  const h = (size * height * zoom.value) / 100;
  ctx.clearRect(0, 0, size, size);
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(
    props.image,
    (size - w) / 2 + x.value * size,
    (size - h) / 2 + y.value * size,
    w,
    h,
  );
  for (const sample of samples.value) {
    const small = sample.getContext("2d");
    if (!small) continue;
    small.clearRect(0, 0, sample.width, sample.height);
    small.imageSmoothingQuality = "high";
    small.drawImage(canvas, 0, 0, sample.width, sample.height);
  }
});

let lastX = 0,
  lastY = 0;
function startDrag(event: PointerEvent) {
  if (!event.isPrimary || event.button !== 0) return;
  preview.value?.setPointerCapture(event.pointerId);
  lastX = event.clientX;
  lastY = event.clientY;
}
function drag(event: PointerEvent) {
  const canvas = preview.value;
  if (!canvas?.hasPointerCapture(event.pointerId)) return;
  const size = canvas.getBoundingClientRect().width;
  move((event.clientX - lastX) / size, (event.clientY - lastY) / size);
  lastX = event.clientX;
  lastY = event.clientY;
}

function confirm() {
  if (!preview.value) return;
  try {
    emit("confirm", iconPng(preview.value));
  } catch {
    message.error(t("device.invalid_image"));
  }
}
</script>

<template>
  <n-modal
    show
    preset="card"
    class="icon-cropper"
    style="width: min(480px, calc(100vw - 24px))"
    :title="t('device.crop_icon')"
    @update:show="emit('cancel')"
  >
    <n-flex vertical :size="12">
      <div class="crop-layout">
        <canvas
          class="crop-area"
          ref="preview"
          width="512"
          height="512"
          tabindex="0"
          :aria-label="t('device.crop_hint')"
          @wheel="wheel"
          @pointerdown="startDrag"
          @pointermove="drag"
          @keydown.left.prevent="move(-0.01, 0)"
          @keydown.right.prevent="move(0.01, 0)"
          @keydown.up.prevent="move(0, -0.01)"
          @keydown.down.prevent="move(0, 0.01)"
        />
        <div class="samples">
          <n-text depth="2">{{ t("device.actual_size") }}</n-text>
          <figure v-for="size in [22, 48]" :key="size">
            <canvas
              ref="samples"
              :width="size"
              :height="size"
              aria-hidden="true"
            />
            <figcaption>{{ size }} px</figcaption>
          </figure>
        </div>
      </div>
      <n-text depth="2" style="font-size: 13px">{{
        t("device.crop_hint")
      }}</n-text>
      <label class="zoom">
        {{ t("device.zoom_icon") }}
        <input
          type="range"
          min="100"
          max="500"
          :value="zoom"
          @input="scale(($event.target as HTMLInputElement).valueAsNumber)"
        />
        <output>{{ zoom }}%</output>
      </label>
    </n-flex>
    <template #footer>
      <n-flex align="center" justify="space-between">
        <n-button text @click="reset">{{ t("device.reset_icon") }}</n-button>
        <n-flex :size="8">
          <n-button @click="emit('cancel')">{{ t("common.cancel") }}</n-button>
          <n-button type="primary" @click="confirm">{{
            t("device.confirm_icon")
          }}</n-button>
        </n-flex>
      </n-flex>
    </template>
  </n-modal>
</template>

<style scoped>
.crop-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 80px;
  align-items: center;
  justify-items: center;
  gap: 16px;
}
.samples,
.samples figure {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 16px;
  margin: 0;
  font-size: 12px;
}
.samples figure {
  gap: 4px;
}
.samples figcaption {
  color: var(--n-text-color-3, inherit);
}
@media (max-width: 460px) {
  .crop-layout {
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
  }
  .samples {
    flex-direction: row;
    align-items: center;
    gap: 24px;
  }
}
.crop-area {
  width: min(100%, 40dvh);
  aspect-ratio: 1;
  touch-action: none;
  cursor: grab;
  background: repeating-conic-gradient(#8882 0 25%, transparent 0 50%) 0 / 20px
    20px;
  outline: 1px solid var(--n-border-color);
}
.crop-area:active {
  cursor: grabbing;
}
.crop-area:focus-visible {
  outline: 2px solid currentColor;
}
.zoom {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) max-content;
  align-items: center;
  gap: 12px;
  font-variant-numeric: tabular-nums;
}
.zoom input {
  min-width: 0;
  cursor: pointer;
  accent-color: var(--n-color-target, #18a058);
}
</style>
