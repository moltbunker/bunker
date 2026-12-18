import head from "../../../docs/brand/moltbot_head.png?no-inline";

export function Brand({ name = "Bunker" }: { name?: string }) {
  return (
    <span className="bunker-brand">
      <img src={head} alt="" draggable={false} width="44" height="34" />
      {name}
    </span>
  );
}
