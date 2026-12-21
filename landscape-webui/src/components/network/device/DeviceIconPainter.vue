<script setup lang="ts">
import { ref, shallowReactive } from "vue";
import { useI18n } from "vue-i18n";
import { useMessage } from "naive-ui";
import { iconPng } from "./iconUpload";

const emit = defineEmits<{ cancel: []; confirm: [png: string] }>();
const { t } = useI18n();
const message = useMessage();
const canvas = ref<HTMLCanvasElement>();
const sample = ref<HTMLCanvasElement>();
const palette = [
  "#222b38",
  "#ffffff",
  "#2477db",
  "#16a06b",
  "#e88519",
  "#da4257",
  "#8853ce",
];
const color = ref(palette[2]);
const width = ref(10);
const erasing = ref(false);
const pointer = ref<number>();
const size = 384;

// Keep a bounded history of completed strokes. A null frame is transparent.
const frames = shallowReactive<(ImageData | null)[]>([null]);
const index = ref(0);

function preview() {
  const target = sample.value;
  const ctx = target?.getContext("2d");
  if (!canvas.value || !target || !ctx) return;
  ctx.clearRect(0, 0, target.width, target.height);
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(canvas.value, 0, 0, target.width, target.height);
}

function restore(position: number) {
  const ctx = canvas.value?.getContext("2d");
  if (!ctx || pointer.value !== undefined) return;
  index.value = position;
  const frame = frames[position];
  if (frame) ctx.putImageData(frame, 0, 0);
  else ctx.clearRect(0, 0, size, size);
  preview();
}

function record(frame: ImageData | null) {
  frames.splice(index.value + 1, frames.length, frame);
  if (frames.length > 25) frames.shift();
  index.value = frames.length - 1;
}

function clear() {
  record(null);
  restore(index.value);
}

function point(event: PointerEvent) {
  const rect = canvas.value!.getBoundingClientRect();
  return {
    x: ((event.clientX - rect.left) / rect.width) * size,
    y: ((event.clientY - rect.top) / rect.height) * size,
  };
}

let last = { x: 0, y: 0 };
function start(event: PointerEvent) {
  if (!event.isPrimary || event.button !== 0 || pointer.value !== undefined)
    return;
  const ctx = canvas.value?.getContext("2d", { willReadFrequently: true });
  if (!ctx) return;
  canvas.value!.setPointerCapture(event.pointerId);
  pointer.value = event.pointerId;
  ctx.globalCompositeOperation = erasing.value
    ? "destination-out"
    : "source-over";
  ctx.strokeStyle = ctx.fillStyle = color.value;
  ctx.lineWidth = width.value * (size / 128);
  ctx.lineCap = "round";
  last = point(event);
  ctx.beginPath();
  ctx.arc(last.x, last.y, ctx.lineWidth / 2, 0, Math.PI * 2);
  ctx.fill();
  preview();
}

function draw(event: PointerEvent) {
  if (pointer.value !== event.pointerId) return;
  const ctx = canvas.value!.getContext("2d")!;
  const next = point(event);
  if (next.x === last.x && next.y === last.y) return;
  ctx.beginPath();
  ctx.moveTo(last.x, last.y);
  ctx.lineTo(next.x, next.y);
  ctx.stroke();
  last = next;
  preview();
}

function finish(event: PointerEvent) {
  if (pointer.value !== event.pointerId) return;
  draw(event);
  pointer.value = undefined;
  const frame = canvas.value!.getContext("2d")!.getImageData(0, 0, size, size);
  const pixels = new Uint32Array(frame.data.buffer);
  const previous = frames[index.value];
  if (previous) {
    const before = new Uint32Array(previous.data.buffer);
    if (pixels.every((value, i) => value === before[i])) return;
  }
  if (pixels.some(Boolean)) record(frame);
  else if (previous) record(null);
}

function cancelStroke(event: PointerEvent) {
  if (pointer.value !== event.pointerId) return;
  pointer.value = undefined;
  restore(index.value);
}

function choose(value: string) {
  color.value = value;
  erasing.value = false;
}

function confirm() {
  if (!canvas.value || !frames[index.value]) return;
  try {
    emit("confirm", iconPng(canvas.value));
  } catch {
    message.error(t("device.invalid_image"));
  }
}
</script>

<template>
  <n-modal
    show
    preset="card"
    class="icon-painter"
    style="width: min(432px, calc(100vw - 24px))"
    :title="t('device.draw_title')"
    :mask-closable="false"
    @update:show="emit('cancel')"
  >
    <n-flex vertical :size="12">
      <n-flex align="center" justify="space-between" :size="4">
        <n-button-group size="small">
          <n-button
            :disabled="!index || pointer !== undefined"
            @click="restore(index - 1)"
            >{{ t("device.undo") }}</n-button
          >
          <n-button
            :disabled="index === frames.length - 1 || pointer !== undefined"
            @click="restore(index + 1)"
            >{{ t("device.redo") }}</n-button
          >
        </n-button-group>
        <n-button
          size="small"
          quaternary
          :disabled="!frames[index] || pointer !== undefined"
          @click="clear"
          >{{ t("device.clear_canvas") }}</n-button
        >
      </n-flex>
      <canvas
        ref="canvas"
        class="draw-area"
        :width="size"
        :height="size"
        :aria-label="t('device.draw_title')"
        @pointerdown="start"
        @pointermove="draw"
        @pointerup="finish"
        @pointercancel="cancelStroke"
        @lostpointercapture="cancelStroke"
      />
      <div class="palette" role="group" :aria-label="t('device.brush_color')">
        <button
          v-for="swatch in palette"
          :key="swatch"
          type="button"
          :style="{ '--ink': swatch }"
          :aria-label="swatch"
          :aria-pressed="!erasing && color === swatch"
          @click="choose(swatch)"
        />
        <input
          type="color"
          :value="color"
          :aria-label="t('device.brush_color')"
          :title="t('device.brush_color')"
          @input="choose(($event.target as HTMLInputElement).value)"
        />
      </div>
      <div class="tools">
        <label>
          {{ t("device.brush_width") }}
          <input type="range" min="2" max="32" v-model.number="width" />
          <output>{{ width }} px</output>
        </label>
        <n-button
          size="small"
          :type="erasing ? 'primary' : 'default'"
          :aria-pressed="erasing"
          @click="erasing = !erasing"
        >
          {{ t("device.eraser") }}
        </n-button>
      </div>
    </n-flex>
    <template #footer>
      <n-flex align="center" justify="space-between">
        <canvas
          ref="sample"
          width="22"
          height="22"
          :title="t('device.actual_size')"
        />
        <n-flex :size="8">
          <n-button @click="emit('cancel')">{{ t("common.cancel") }}</n-button>
          <n-button
            type="primary"
            :disabled="!frames[index] || pointer !== undefined"
            @click="confirm"
            >{{ t("device.confirm_icon") }}</n-button
          >
        </n-flex>
      </n-flex>
    </template>
  </n-modal>
</template>

<style scoped>
.draw-area {
  align-self: center;
  width: min(100%, max(180px, 100dvh - 330px));
  aspect-ratio: 1;
  touch-action: none;
  cursor: crosshair;
  background: repeating-conic-gradient(#8882 0 25%, transparent 0 50%) 0 / 20px
    20px;
  outline: 1px solid var(--n-border-color);
}
.palette,
.tools,
label {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.palette button {
  background: none;
  border: 0;
  padding: 4px;
  cursor: pointer;
  color: inherit;
}
.palette button::before {
  content: "";
  display: block;
  border-radius: 50%;
  width: 22px;
  height: 22px;
  background: var(--ink);
  border: 1px solid #8886;
}
.palette button[aria-pressed="true"]::before {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
.palette input {
  width: 30px;
  height: 30px;
  padding: 0;
  background: transparent;
  border: none;
  cursor: pointer;
}
.tools {
  gap: 12px;
}
label {
  min-width: 0;
  flex: 1;
  gap: 8px;
  font-variant-numeric: tabular-nums;
}
label input {
  min-width: 0;
  flex: 1;
  cursor: pointer;
  accent-color: var(--n-color-target, #18a058);
}
</style>
