import type { PlanDraft } from "@bunker/schemas";
import { Box, Check, Clock3, FileSearch, HardDrive, Layers3, ShieldCheck } from "lucide-react";

type Plan = { plan: PlanDraft; plan_sha256: string };

export function PlanSummary({ value }: { value?: Plan | undefined }) {
  if (!value)
    return (
      <div className="plan-placeholder">
        <FileSearch aria-hidden="true" size={38} strokeWidth={1.4} />
        <h2>Review before deployment</h2>
        <p>Check placement, permissions and costs against the plan your local daemon reads.</p>
      </div>
    );
  const { name, service, network, placement, author } = value.plan;
  const limits = service.limits;
  const rows = [
    ["Network", network.alias],
    ["Public routes", network.public_routes.join(", ")],
    ["Local / remote", `${placement.local_if_available} / ${placement.remote_if_available}`],
    ["Ready to launch", `${placement.minimum_ready} required`],
    ["Maximum spend", placement.max_spend_microunits === "0" ? "0 microunits" : "Unspecified"],
    ["Guest effects", `${limits.effects_per_event} per event`],
    ["Build attempts", `${author.max_builds_per_revision} per revision`],
  ];
  const tiles = [
    { icon: Layers3, label: "Instances", count: placement.desired_instances },
    { icon: HardDrive, label: "Remote copies", count: placement.remote_storage_copies },
    { icon: Clock3, label: "Duration", count: `${placement.duration_seconds} s` },
  ];
  return (
    <div className="plan-summary">
      <div className="summary-title">
        <Box aria-hidden="true" size={21} />
        <h2>{name}</h2>
        <span>
          <Check aria-hidden="true" size={14} />
          Validated
        </span>
      </div>
      <dl className="plan-tiles">
        {tiles.map(({ icon: Glyph, label, count }) => (
          <div key={label}>
            <dt>
              <Glyph aria-hidden="true" size={14} />
              {label}
            </dt>
            <dd>{count}</dd>
          </div>
        ))}
      </dl>
      <dl className="plan-values">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
      <div className="plan-digest">
        <span>
          <ShieldCheck size={15} aria-hidden="true" />
          Plan SHA-256
        </span>
        <code data-plan-digest="">{value.plan_sha256}</code>
      </div>
      <details>
        <summary>Show normalized plan</summary>
        <pre>{JSON.stringify(value.plan, null, 2)}</pre>
      </details>
    </div>
  );
}
