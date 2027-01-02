export function formatPercent(value: number | null): string {
  return value === null
    ? "Indisponible"
    : `${value.toLocaleString("fr-FR", {
        maximumFractionDigits: 1,
      })} %`;
}

export function formatBytes(
  value: number | null | undefined,
): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    return "Indisponible";
  }
  if (value < 1024) return `${value} o`;
  const units = ["Ko", "Mo", "Go", "To"];
  let amount = value / 1024;
  let unitIndex = 0;
  while (amount >= 1024 && unitIndex < units.length - 1) {
    amount /= 1024;
    unitIndex += 1;
  }
  return `${amount.toLocaleString("fr-FR", {
    maximumFractionDigits: 1,
  })} ${units[unitIndex]}`;
}
