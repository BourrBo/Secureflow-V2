import { createFileRoute } from "@tanstack/react-router";
import { ModulePage } from "@/components/dashboard/ModulePage";
export const Route = createFileRoute("/dashboard/apk")({
  component: () => (
    <ModulePage
      module="apk"
      description="Static analysis of Android apps: manifest misconfigurations, exported components, signing weaknesses, risky permissions and hardcoded secrets."
    />
  ),
});
