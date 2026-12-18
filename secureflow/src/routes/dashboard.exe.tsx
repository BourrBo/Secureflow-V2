import { createFileRoute } from "@tanstack/react-router";
import { ModulePage } from "@/components/dashboard/ModulePage";
export const Route = createFileRoute("/dashboard/exe")({
  component: () => (
    <ModulePage
      module="exe"
      description="Static analysis of Windows executables: exploit-mitigation flags, code signing, packing, risky imports and embedded secrets or endpoints."
    />
  ),
});
