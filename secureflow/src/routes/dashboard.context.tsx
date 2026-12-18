import { createFileRoute } from "@tanstack/react-router";
import { Panel } from "@/components/dashboard/primitives";
import { ContextGraph } from "../../P2-Context-and-Supply-Chain/Phase-3 (Attack Paths API and Graph UI)/ContextGraph";

export const Route = createFileRoute("/dashboard/context")({
  component: ContextPage,
});

function ContextPage() {
  if (import.meta.env.VITE_P2_CONTEXT_ENABLED !== "true") {
    return <Panel>Dependency graph is disabled for this deployment.</Panel>;
  }
  return <ContextGraph />;
}
