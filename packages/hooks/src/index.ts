import { desktopPlatform } from "@bunker/schemas";
import { useMemo } from "react";

export function usePlatformLabel(platform: unknown) {
  return useMemo(() => {
    const result = desktopPlatform.safeParse(platform);
    if (!result.success) return "Browser";
    return result.data === "darwin" ? "macOS" : "Linux";
  }, [platform]);
}
