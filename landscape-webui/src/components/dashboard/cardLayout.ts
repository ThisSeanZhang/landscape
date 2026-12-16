// Grid units have different pixel sizes as the sidebar and viewport change.
export function cardLayout(width: number, height: number) {
  if (width < 180 || (width < 300 && height < 190)) return "compact";
  if (width < 300) return "narrow";
  if (width >= 740 && height >= 105 && height < 225) return "wide";
  if (height < 190) return "strip";
  if (width >= 480 && height >= 280) return "expanded";
  return "standard";
}

export type CardLayout = ReturnType<typeof cardLayout>;
