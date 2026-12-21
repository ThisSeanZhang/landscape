const maxBytes = 2 * 1024 * 1024;
const pngLimit = 64 * 1024;

function decodeBase64(value: string): Blob {
  const data = value
    .trim()
    .replace(/^data:image\/(?:png|jpeg|webp|svg\+xml);base64,/i, "");
  if (data.length > Math.ceil(maxBytes / 3) * 4) throw new Error("size");
  const binary = atob(data);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  const type = binary.startsWith("\x89PNG")
    ? "image/png"
    : binary.startsWith("\xff\xd8")
      ? "image/jpeg"
      : binary.startsWith("RIFF") && binary.slice(8, 12) === "WEBP"
        ? "image/webp"
        : "image/svg+xml";
  return new Blob([bytes], { type });
}

// Decode only as an image. Never put uploaded markup into the document.
export async function loadIconImage(
  source: File | string,
): Promise<HTMLImageElement> {
  const blob = typeof source === "string" ? decodeBase64(source) : source;
  if (
    !blob.size ||
    blob.size > maxBytes ||
    !/^image\/(png|jpeg|webp|svg\+xml)$/.test(blob.type)
  ) {
    throw new Error("format");
  }
  const url = URL.createObjectURL(blob);
  try {
    const image = new Image();
    image.src = url;
    await image.decode();
    const { naturalWidth: w, naturalHeight: h } = image;
    if (!w || !h) throw new Error("dimensions");
    return image;
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function iconPng(preview: HTMLCanvasElement): string {
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("canvas");
  // Noisy images may exceed the storage limit even at 128px.
  for (const size of [128, 96]) {
    canvas.width = canvas.height = size;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(preview, 0, 0, size, size);
    const png = canvas.toDataURL("image/png").split(",")[1];
    if (png && atob(png).length <= pngLimit) return png;
  }
  throw new Error("size");
}
