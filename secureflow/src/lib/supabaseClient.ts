import { createClient } from "@supabase/supabase-js";
import { requireProductionHttpsUrl } from "./transport";

const url = import.meta.env.VITE_SUPABASE_URL as string | undefined;
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined;

if (!url || !anonKey) {
  console.warn(
    "VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY are not set — authentication will not work until both are configured as environment variables.",
  );
}

if (import.meta.env.PROD) {
  requireProductionHttpsUrl(url, "VITE_SUPABASE_URL");
  if (!anonKey) {
    throw new Error(
      "VITE_SUPABASE_ANON_KEY must be configured in production.",
    );
  }
}

export const supabase = createClient(url ?? "", anonKey ?? "");
